//! Deny-by-default sandbox for whole agents.
//!
//! [`HostSandbox`](crate::HostSandbox) starts from "read everything except a
//! deny list". That is not enough for an agent that chooses its own commands,
//! so [`StrictPolicy`] starts from nothing: a process sees system folders, the
//! folders it is given, and the loopback ports it is given.
//!
//! Only macOS (Seatbelt) is implemented. Everywhere else
//! [`StrictPolicy::wrap`] fails, and callers must not run the agent.

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use crate::{
    escape_sbpl_string, home_dir, path_string, validate_arg, CommandPlan, Error, Result,
    WrappedCommand, SANDBOX_EXEC_PATH,
};

/// System folders every command-line program needs to read.
const SYSTEM_READS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Apple",
    "/Library/Developer/CommandLineTools",
    "/private/etc",
    "/private/var/db/timezone",
    "/private/var/select",
    // Not all of `/dev`: the owner's other terminals are there.
    "/dev/autofs_nowait",
    "/dev/dtracehelper",
    "/dev/fd",
    "/dev/null",
    "/dev/random",
    "/dev/stderr",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/urandom",
    "/dev/zero",
];

/// Where Apple's command-line tools are when nothing else was selected.
const DEVELOPER_FOLDERS: &[&str] = &[
    "/private/var/db/xcode_select_link",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents/Developer",
];

/// Links and folders that path lookups pass through.
const SYSTEM_LOOKUPS: &[&str] = &[
    "/",
    "/etc",
    "/tmp",
    "/var",
    "/private",
    "/private/tmp",
    "/private/var",
    "/private/var/db",
    "/private/var/db/xcode_select_link",
    "/Library",
    "/Library/Developer",
];

/// Services a plain command-line program looks up. No keychain, clipboard,
/// Apple events or app launching.
const MACH_SERVICES: &[&str] = &[
    "com.apple.system.opendirectoryd.libinfo",
    "com.apple.system.logger",
    "com.apple.system.notification_center",
    "com.apple.trustd",
    "com.apple.trustd.agent",
];

/// Folders and files that hold sign-ins or keys, relative to the home folder. A
/// policy that would open one of them, or a folder above it, is refused.
const SECRET_HOME_FOLDERS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".x0x",
    ".config/gcloud",
    ".config/gh",
    ".config/x0x-symphony",
    ".claude/.credentials.json",
    ".gemini",
    ".grok/auth.json",
    ".docker",
    ".kube",
    "Library/Keychains",
    "Library/Application Support",
    "Library/Cookies",
    "Library/Messages",
    "Library/Mail",
];

/// Folders whose direct children are whole homes, volumes or system areas.
const BROAD_PARENTS: &[&str] = &["/Users", "/home", "/Volumes", "/private"];

/// Parts of `.git` that can make git run a command later, outside the sandbox.
const GIT_PROTECTED: &[&str] = &[
    "hooks",
    "commondir",
    "config",
    "config.worktree",
    "info",
    "modules",
    "worktrees",
];

/// What an agent may reach. Everything not listed is denied.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StrictPolicy {
    read_only: BTreeSet<PathBuf>,
    read_write: BTreeSet<PathBuf>,
    write_protected: BTreeSet<PathBuf>,
    secrets: BTreeSet<PathBuf>,
    loopback_ports: BTreeSet<u16>,
    listen: bool,
}

impl StrictPolicy {
    /// A policy that allows nothing beyond system folders.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether this machine can enforce a strict policy.
    #[must_use]
    pub fn available() -> bool {
        cfg!(target_os = "macos") && Path::new(SANDBOX_EXEC_PATH).is_file()
    }

    /// Check that this machine can enforce the policy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SandboxUnavailable`] when it cannot.
    pub fn require() -> Result<()> {
        if !Self::available() {
            return Err(Error::SandboxUnavailable {
                backend: "strict".to_owned(),
                message: "a deny-by-default sandbox is only available on macOS so far".to_owned(),
            });
        }
        Ok(())
    }

    /// Allow reading and running files under `path`, which may be one file.
    ///
    /// # Errors
    ///
    /// Returns an error when the path does not exist or is too broad to be
    /// safe, such as `/`, a home folder, or a folder that holds sign-ins.
    pub fn read_only(mut self, path: &Path) -> Result<Self> {
        self.read_only.insert(checked_path(path)?);
        Ok(self)
    }

    /// Allow reading and changing files under `path`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::read_only`].
    pub fn read_write(mut self, path: &Path) -> Result<Self> {
        self.read_write.insert(checked_path(path)?);
        Ok(self)
    }

    /// Allow changing a git checkout, except the parts that make git run
    /// commands later, outside this sandbox.
    ///
    /// # Errors
    ///
    /// Same as [`Self::read_only`].
    pub fn workspace(mut self, path: &Path) -> Result<Self> {
        let path = checked_path(path)?;
        self.write_protected.insert(path.join(".git"));
        self.read_write.insert(path);
        Ok(self)
    }

    /// Keep one file out of reach even if a folder above it is readable. The
    /// file does not have to exist yet.
    ///
    /// # Errors
    ///
    /// Returns an error for a relative path or one with `..`: the rule would
    /// name another file than the one that is read later.
    pub fn secret(mut self, path: &Path) -> Result<Self> {
        whole_path(path)?;
        // The file or the folders above it may not exist yet, or be replaced
        // later.
        let real = path.ancestors().skip(1).find_map(|folder| {
            let rest = path.strip_prefix(folder).ok()?;
            Some(std::fs::canonicalize(folder).ok()?.join(rest))
        });
        self.secrets.extend(real);
        // Where it leads, if it is a link.
        self.secrets.extend(std::fs::canonicalize(path));
        Ok(self)
    }

    /// The selected Apple developer folder. Its `usr/bin` holds the real `git`
    /// and compilers; the ones in `/usr/bin` only look them up, which does not
    /// work inside a sandbox.
    #[must_use]
    pub fn developer_folder() -> Option<PathBuf> {
        DEVELOPER_FOLDERS
            .iter()
            .filter_map(|folder| std::fs::canonicalize(folder).ok())
            .find(|folder| folder.join("usr/bin").is_dir())
    }

    /// Allow connecting to one loopback TCP port.
    #[must_use]
    pub fn loopback_port(mut self, port: u16) -> Self {
        self.loopback_ports.insert(port);
        self
    }

    /// Allow opening ports of its own.
    ///
    /// This is wider than it sounds. macOS cannot refuse the callers, and does
    /// not hold the program to loopback: other machines on the same network can
    /// connect too, and take whatever the program hands out.
    #[must_use]
    pub const fn listen(mut self) -> Self {
        self.listen = true;
        self
    }

    /// Wrap a command so that it can only start inside this policy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SandboxUnavailable`] when this machine cannot enforce
    /// the policy, and an error when the command is malformed.
    pub fn wrap(&self, plan: &CommandPlan) -> Result<WrappedCommand> {
        Self::require()?;
        // Whoever can write a folder can rename it, and with it the secret.
        for secret in &self.secrets {
            if self
                .read_write
                .iter()
                .any(|folder| secret.starts_with(folder))
            {
                return Err(refused(
                    secret,
                    "is a sign-in inside a folder the agent can change",
                ));
            }
        }
        validate_arg(&plan.program)?;
        for arg in &plan.args {
            validate_arg(arg)?;
        }
        let mut args = vec![
            "-p".to_owned(),
            self.seatbelt_profile(),
            "--".to_owned(),
            plan.program.clone(),
        ];
        args.extend(plan.args.iter().cloned());
        Ok(WrappedCommand {
            program: SANDBOX_EXEC_PATH.to_owned(),
            args,
            cwd: plan.cwd.clone(),
            env_additions: std::collections::BTreeMap::new(),
        })
    }

    fn seatbelt_profile(&self) -> String {
        let mut reads: BTreeSet<PathBuf> = SYSTEM_READS.iter().map(PathBuf::from).collect();
        // Machines with only Xcode keep `git` and `cc` inside the selected
        // developer folder.
        reads.extend(Self::developer_folder());
        reads.extend(self.read_only.iter().cloned());
        reads.extend(self.read_write.iter().cloned());

        let mut lookups: BTreeSet<PathBuf> = SYSTEM_LOOKUPS.iter().map(PathBuf::from).collect();
        for path in &reads {
            lookups.extend(path.ancestors().skip(1).map(Path::to_path_buf));
        }

        let mut lines = vec![
            "(version 1)".to_owned(),
            "(deny default)".to_owned(),
            "(allow process-exec process-fork)".to_owned(),
            // The kernel applies this to one launch of the sandbox, which is
            // what lets a helper inside it find every process it started.
            "(allow signal (target same-sandbox))".to_owned(),
            "(allow process-info* (target self))".to_owned(),
            "(allow sysctl-read)".to_owned(),
            rule("allow file-read-metadata", "literal", &lookups),
            "(allow file-read* (literal \"/\"))".to_owned(),
            rule("allow file-read*", "subpath", &reads),
            "(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\"))".to_owned(),
            "(allow file-ioctl (literal \"/dev/null\"))".to_owned(),
            "(allow pseudo-tty)".to_owned(),
            "(allow file-read* file-write* file-ioctl (literal \"/dev/ptmx\"))".to_owned(),
            "(allow file-read* file-write* file-ioctl (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))".to_owned(),
            "(allow ipc-posix-shm-read-data ipc-posix-shm-read-metadata (ipc-posix-name-prefix \"apple.\"))".to_owned(),
        ];
        let services: Vec<String> = MACH_SERVICES
            .iter()
            .map(|name| format!("(global-name \"{name}\")"))
            .collect();
        lines.push(format!("(allow mach-lookup {})", services.join(" ")));
        if !self.read_write.is_empty() {
            lines.push(rule("allow file-write*", "subpath", &self.read_write));
            for side in ["local", "remote"] {
                let sockets: Vec<String> = self
                    .read_write
                    .iter()
                    .map(|path| format!(" ({side} unix-socket (subpath {}))", quoted(path)))
                    .collect();
                lines.push(format!("(allow network*{})", sockets.concat()));
            }
        }
        for port in &self.loopback_ports {
            lines.push(format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))"
            ));
        }
        if self.listen {
            lines
                .push("(allow network-bind network-inbound (local ip \"localhost:*\"))".to_owned());
        }
        // Last match wins, so these stay after every allow.
        for git in &self.write_protected {
            let inside: Vec<String> = GIT_PROTECTED
                .iter()
                .map(|name| format!("(subpath {})", quoted(&git.join(name))))
                .collect();
            lines.push(format!(
                "(deny file-write* (literal {}) {})",
                quoted(git),
                inside.join(" ")
            ));
        }
        if !self.secrets.is_empty() {
            lines.push(rule(
                "deny file-read* file-write*",
                "literal",
                &self.secrets,
            ));
        }
        lines.join("\n")
    }
}

fn rule(verb: &str, matcher: &str, paths: &BTreeSet<PathBuf>) -> String {
    let paths: Vec<String> = paths
        .iter()
        .map(|path| format!(" ({matcher} {})", quoted(path)))
        .collect();
    format!("({verb}{})", paths.concat())
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", escape_sbpl_string(&path_string(path)))
}

fn is_plain_text(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|text| !text.chars().any(char::is_control))
}

fn whole_path(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.components().any(|part| part == Component::ParentDir)
        || !is_plain_text(path)
    {
        return Err(refused(
            path,
            "must be an absolute path in plain text without '..'",
        ));
    }
    Ok(())
}

/// Resolve links, then refuse anything that would hand over more than a
/// project or a tool.
fn checked_path(path: &Path) -> Result<PathBuf> {
    whole_path(path)?;
    let real = std::fs::canonicalize(path).map_err(|source| Error::sandbox_io(path, source))?;
    if !is_plain_text(&real) {
        return Err(refused(
            &real,
            "must be plain text without control characters",
        ));
    }
    let parent = real.parent().unwrap_or(&real);
    if real.components().count() < 3 || BROAD_PARENTS.iter().any(|broad| parent == Path::new(broad))
    {
        return Err(refused(&real, "is too broad"));
    }
    let home = home_dir().ok_or_else(|| refused(&real, "cannot be checked without HOME"))?;
    let home = std::fs::canonicalize(&home).unwrap_or(home);
    if home.starts_with(&real) {
        return Err(refused(&real, "would open a whole home folder"));
    }
    for secret in SECRET_HOME_FOLDERS {
        let secret = home.join(secret);
        if real.starts_with(&secret) || secret.starts_with(&real) {
            return Err(refused(&real, "would open a folder that holds sign-ins"));
        }
    }
    Ok(real)
}

fn refused(path: &Path, reason: &str) -> Error {
    Error::invalid_config("sandbox.path", format!("{} {reason}", path.display()))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn refuses_paths_that_hand_over_too_much() {
        let home = home_dir().expect("tests need HOME");
        for path in [
            Path::new("/"),
            Path::new("/usr"),
            &home,
            home.parent().expect("parent"),
        ] {
            assert!(
                StrictPolicy::new().read_only(path).is_err(),
                "{path:?} was accepted"
            );
            assert!(
                StrictPolicy::new().workspace(path).is_err(),
                "{path:?} was accepted"
            );
        }
        assert!(StrictPolicy::new()
            .read_only(Path::new("relative"))
            .is_err());
        assert!(StrictPolicy::new()
            .read_only(Path::new("/usr/../usr/bin"))
            .is_err());
        assert!(StrictPolicy::new()
            .read_only(Path::new("/no/such/folder"))
            .is_err());
    }

    #[test]
    fn refuses_a_link_that_leads_to_a_broad_path() {
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().expect("tempdir");
            let link = dir.path().join("innocent");
            std::os::unix::fs::symlink("/", &link).expect("symlink");
            assert!(StrictPolicy::new().read_only(&link).is_err());
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn refuses_to_run_where_it_cannot_be_enforced() {
        let plan = CommandPlan::new(
            "true",
            vec![],
            "/".into(),
            std::collections::BTreeMap::new(),
        );
        assert!(matches!(
            StrictPolicy::new().wrap(&plan),
            Err(Error::SandboxUnavailable { .. })
        ));
    }

    #[cfg(target_os = "macos")]
    mod enforced {
        use super::*;
        use std::{collections::BTreeMap, net::TcpListener, process::Command};

        struct Place {
            _root: tempfile::TempDir,
            inside: PathBuf,
            outside: PathBuf,
        }

        fn place() -> Place {
            let root = tempfile::tempdir().expect("tempdir");
            let base = root.path().canonicalize().expect("real path");
            let (inside, outside) = (base.join("a \"quoted\" job"), base.join("outside"));
            std::fs::create_dir_all(inside.join(".git/hooks")).expect("dirs");
            std::fs::write(inside.join(".git/config"), "").expect("config");
            std::fs::create_dir(&outside).expect("dir");
            std::fs::write(outside.join("note"), "x").expect("note");
            Place {
                _root: root,
                inside,
                outside,
            }
        }

        fn run(policy: &StrictPolicy, cwd: &Path, script: &str) -> bool {
            let plan = CommandPlan::new(
                "/bin/sh",
                vec!["-c".to_owned(), script.to_owned()],
                cwd.to_path_buf(),
                BTreeMap::new(),
            );
            let wrapped = policy.wrap(&plan).expect("wrap");
            Command::new(wrapped.program)
                .args(wrapped.args)
                .current_dir(wrapped.cwd)
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .output()
                .expect("sandbox-exec starts")
                .status
                .success()
        }

        #[test]
        fn files_outside_the_given_folders_are_closed() {
            let place = place();
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy");
            assert!(run(&policy, &place.inside, "echo hi > made && cat made"));
            let note = place.outside.join("note");
            let note = note.display();
            assert!(!run(&policy, &place.inside, &format!("cat '{note}'")));
            assert!(!run(&policy, &place.inside, &format!("echo x > '{note}'")));
            assert!(!run(
                &policy,
                &place.inside,
                &format!("ls '{}'", place.outside.display())
            ));
            // A link out of the workspace does not help.
            assert!(!run(
                &policy,
                &place.inside,
                &format!("ln -s '{note}' l; cat l")
            ));
            let open = StrictPolicy::new()
                .workspace(&place.inside)
                .and_then(|policy| policy.read_only(&place.outside))
                .expect("policy");
            assert!(run(&open, &place.inside, &format!("cat '{note}'")));
            assert!(!run(&open, &place.inside, &format!("echo x > '{note}'")));
        }

        #[test]
        fn git_cannot_be_made_to_run_something_later() {
            let place = place();
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy");
            assert!(run(&policy, &place.inside, "echo x > .git/index"));
            for attack in [
                "echo x > .git/hooks/post-checkout",
                "echo x > .git/config",
                "echo x > .git/config.worktree",
                "mv .git old",
                "mv .git/hooks old-hooks",
                "rm -rf .git/hooks",
                "ln -f .git/config linked && echo x > linked",
                "mkdir -p .git/modules/a && echo x > .git/modules/a/config",
                "mkdir -p .git/info && echo x > .git/info/attributes",
                "echo ../evil > .git/commondir",
                "mkdir -p .git/worktrees/a && echo x > .git/worktrees/a/config.worktree",
                // The file system does not tell these from the plain names.
                "echo x > .git/CONFIG.WORKTREE",
                "echo x > .GIT/HOOKS/post-checkout",
                "mkdir -p .git/tmp && mv .git/tmp .git/Info",
                "echo x > .git/hoo\u{212a}s/post-merge",
            ] {
                // The same command works without the protection, so a refusal
                // below comes from the sandbox.
                let other = self::place();
                let plain = StrictPolicy::new()
                    .read_write(&other.inside)
                    .expect("policy");
                assert!(run(&plain, &other.inside, attack), "never works: {attack}");
                assert!(!run(&policy, &place.inside, attack), "allowed: {attack}");
            }
        }

        #[test]
        fn a_secret_stays_shut_inside_a_readable_folder() {
            let place = place();
            let vendor = tempfile::tempdir().expect("tempdir");
            std::fs::write(vendor.path().join("program"), "x").expect("program");
            let secret = vendor.path().join("sign-in");
            let deep = vendor.path().join("later/sign-in");
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .and_then(|policy| policy.read_only(vendor.path()))
                .and_then(|policy| policy.secret(&secret))
                .and_then(|policy| policy.secret(&deep))
                .expect("policy");
            for odd in ["sign-in", "", "/safe/later/../sign-in", "/safe/a\nb"] {
                assert!(StrictPolicy::new().secret(Path::new(odd)).is_err());
            }
            std::fs::create_dir(vendor.path().join("later")).expect("folder");
            std::fs::write(&deep, "x").expect("secret");
            // Written after the policy was made, as a new sign-in would be.
            std::fs::write(&secret, "x").expect("secret");
            let read = |file: &str| {
                let path = vendor.path().join(file);
                run(&policy, &place.inside, &format!("cat '{}'", path.display()))
            };
            assert!(read("program"));
            assert!(!read("sign-in"));
            assert!(!read("later/sign-in"));

            let inside = StrictPolicy::new()
                .workspace(&place.inside)
                .and_then(|policy| policy.secret(&place.inside.join("sign-in")))
                .expect("policy");
            let plan = CommandPlan::new(
                "true",
                Vec::new(),
                place.inside.clone(),
                std::collections::BTreeMap::new(),
            );
            assert!(inside.wrap(&plan).is_err());
        }

        #[test]
        fn other_terminals_stay_shut() {
            let place = place();
            let note = place.inside.join("terminal");
            let mut terminal = Command::new("/usr/bin/script")
                .args(["-q", "/dev/null", "/bin/sh", "-c"])
                .arg(format!("tty > '{}'; sleep 5", note.display()))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("terminal");
            let mut name = String::new();
            for _ in 0..200 {
                name = std::fs::read_to_string(&note).unwrap_or_default();
                if name.ends_with('\n') {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let name = name.trim();
            assert!(name.starts_with("/dev/ttys"), "{name:?}");
            std::fs::File::open(name).expect("its owner can open it");
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy");
            assert!(!run(&policy, &place.inside, &format!(": < {name}")));
            assert!(!run(&policy, &place.inside, &format!(": > {name}")));
            let _ = terminal.kill();
            let _ = terminal.wait();
        }

        #[test]
        fn the_developer_folders_git_works() {
            let Some(developer) = StrictPolicy::developer_folder() else {
                return;
            };
            let place = place();
            let git = developer.join("usr/bin/git");
            if git.is_file() {
                let policy = StrictPolicy::new()
                    .workspace(&place.inside)
                    .expect("policy");
                let git = format!("'{}' --version", git.display());
                assert!(run(&policy, &place.inside, &git));
            }
        }

        #[test]
        fn only_the_given_loopback_ports_answer() {
            let place = place();
            let allowed = TcpListener::bind("127.0.0.1:0").expect("listener");
            let refused = TcpListener::bind("127.0.0.1:0").expect("listener");
            let port = |l: &TcpListener| l.local_addr().expect("address").port();
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy")
                .loopback_port(port(&allowed));
            let connect = |port: u16| {
                run(
                    &policy,
                    &place.inside,
                    &format!("nc -z -w 2 127.0.0.1 {port}"),
                )
            };
            assert!(connect(port(&allowed)));
            assert!(!connect(port(&refused)));
            assert!(!run(&policy, &place.inside, "nc -z -w 2 1.1.1.1 443"));
            let listen = "perl -MSocket -e 'socket(S,PF_INET,SOCK_STREAM,0);bind(S,sockaddr_in(0,INADDR_LOOPBACK)) or exit 1;listen(S,1) or exit 1'";
            assert!(!run(&policy, &place.inside, listen));
            assert!(!run(
                &policy,
                &place.inside,
                &listen.replace("INADDR_LOOPBACK", "INADDR_ANY")
            ));

            // Opening a port does not open a way out.
            let listening = policy.listen();
            assert!(run(&listening, &place.inside, listen));
            let refused = port(&refused);
            for closed in [format!("127.0.0.1 {refused}"), "1.1.1.1 443".to_owned()] {
                assert!(!run(
                    &listening,
                    &place.inside,
                    &format!("nc -z -w 2 {closed}")
                ));
            }
        }

        #[test]
        fn processes_outside_the_sandbox_cannot_be_signalled() {
            let place = place();
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy");
            let me = std::process::id();
            assert!(!run(&policy, &place.inside, &format!("kill -0 {me}")));
            assert!(run(&policy, &place.inside, "sleep 5 & kill -9 $!"));
        }

        #[test]
        fn keychain_and_clipboard_are_closed() {
            let place = place();
            let policy = StrictPolicy::new()
                .workspace(&place.inside)
                .expect("policy");
            assert!(!run(&policy, &place.inside, "security show-keychain-info"));
            assert!(!run(
                &policy,
                &place.inside,
                "[ -n \"$(pbpaste | head -c1)\" ]"
            ));
        }
    }
}
