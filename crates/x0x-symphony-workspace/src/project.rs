//! Starting a job from a copy of the owner's project.
//!
//! The copy holds the project as it is now, uncommitted work included. The
//! project itself is only read. Copying is quick and takes hardly any room on
//! file systems that can share data between files, such as APFS.

use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Seek, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use tracing::warn;

use crate::error::{Error, Result};

/// Untracked files above this size are left behind. They are nearly always
/// results or downloads, and git would have to read every byte.
/// Files that differ from the last commit. Both names of a renamed one.
const CHANGED: &[&str] = &[
    "diff",
    "--name-only",
    "-z",
    "--no-renames",
    "--ignore-submodules",
    "HEAD",
];
/// Short enough for one command.
pub(crate) const NAMES_AT_ONCE: usize = 100;
/// Runs of git for one list of names.
const MOST_QUESTIONS: usize = 64;
const LARGEST_UNTRACKED: u64 = 10 * 1024 * 1024;
const NAMES_IN_LOG: usize = 10;

/// A project folder that jobs start from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Project {
    folder: PathBuf,
    history: u32,
    never_history: bool,
}

/// Where a job started. Kept where the agent cannot change it.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Start {
    /// The commit in the copy that holds exactly what was copied.
    pub(crate) commit: String,
    /// The project's own commit at that time, if it had one.
    pub(crate) base: Option<String>,
    /// Files that the owner had changed or added since `base`.
    pub(crate) unfinished: Vec<String>,
    /// How many commits were copied at most. Older versions did not say.
    #[serde(default)]
    history: Option<u32>,
}

impl Project {
    /// A project at `folder`, the top of a git repository. The copy gets the
    /// last `history` commits; 0 leaves the history out.
    #[must_use]
    pub fn new(folder: impl Into<PathBuf>, history: u32) -> Self {
        Self {
            folder: folder.into(),
            history,
            never_history: false,
        }
    }

    /// Leave the history out, and refuse to go on with a copy that has it. For
    /// a model that is somebody else's.
    #[must_use]
    pub const fn without_history(mut self) -> Self {
        self.history = 0;
        self.never_history = true;
        self
    }

    /// Check that jobs under `root` can start from this project.
    pub(crate) fn checked(mut self, root: &Path) -> Result<Self> {
        self.folder = fs::canonicalize(&self.folder)
            .map_err(|source| self.error(format!("cannot be opened: {source}")))?;
        if root.starts_with(&self.folder) || self.folder.starts_with(root) {
            return Err(self.error("the project and workspace.root must not contain each other"));
        }
        let home = std::env::home_dir().and_then(|home| fs::canonicalize(home).ok());
        if home.is_some_and(|home| home.starts_with(&self.folder)) {
            return Err(self.error("holds a whole home folder"));
        }
        let place = self.ask(&["rev-parse", "--is-inside-work-tree", "--show-cdup"])?;
        if place.trim_ascii() != b"true" {
            return Err(self.error("is not the top folder of a git repository"));
        }
        Ok(self)
    }

    /// Refuse a copy that has the project's history if it may not.
    pub(crate) fn check_copy(&self, start: Option<&Start>) -> Result<()> {
        if self.never_history && start.is_none_or(|start| start.history != Some(0)) {
            return Err(Error::HasHistory);
        }
        Ok(())
    }

    pub(crate) fn folder(&self) -> &Path {
        &self.folder
    }

    /// Copy the project into the empty folder `into`.
    pub(crate) fn copy_into(&self, into: &Path) -> Result<Start> {
        let base = self.last_commit()?;
        let unfinished = self.copy_files(into, base.is_some())?;
        let format = trimmed(&self.ask(&["rev-parse", "--show-object-format"])?);
        let format = format!("--object-format={format}");
        self.git_in(
            into,
            &["init", "--quiet", "--template=", "-b", "job", &format],
        )?;
        // The agent cannot change this file, and has no settings of its own.
        self.git_in(into, &["config", "user.name", "agent"])?;
        self.git_in(into, &["config", "user.email", "agent@localhost"])?;
        if self.history > 0 && base.is_some() {
            self.copy_history(into)?;
        }
        // `--force`, because the project may track files that it also ignores.
        self.git_in(into, &["add", "--all", "--force"])?;
        self.git_in(
            into,
            &[
                "commit",
                "--quiet",
                "--allow-empty",
                "--no-verify",
                "--no-gpg-sign",
                "-m",
                "Start of the job",
            ],
        )?;
        let commit = self.git_in(into, &["rev-parse", "HEAD"])?;
        Ok(Start {
            commit: trimmed(&commit),
            base,
            unfinished,
            history: Some(self.history),
        })
    }

    fn copy_history(&self, into: &Path) -> Result<()> {
        let mut fetch = clean_git(into);
        fetch
            .args(["fetch", "--quiet", "--no-tags", "--depth"])
            .arg(self.history.to_string())
            .arg(&self.folder)
            .arg("HEAD");
        self.output(&mut fetch)?;
        self.git_in(into, &["update-ref", "refs/heads/job", "FETCH_HEAD"])?;
        self.git_in(into, &["read-tree", "FETCH_HEAD"])?;
        // It names the project's folder.
        let _ = fs::remove_file(into.join(".git/FETCH_HEAD"));
        Ok(())
    }

    /// Copy the files, and return the names of those that are not committed.
    fn copy_files(&self, into: &Path, has_commits: bool) -> Result<Vec<String>> {
        let tracked = self.ask(&["ls-files", "-z", "--cached", "--deduplicate"])?;
        let untracked = self.ask(&["ls-files", "-z", "--others", "--exclude-standard"])?;
        let mut unfinished = if has_commits {
            let mut changed = names(&self.ask(CHANGED)?);
            changed.extend(self.changed_unseen()?);
            changed
        } else {
            names(&tracked)
        };
        let mut copy = FileCopy {
            from: &self.folder,
            into,
            folders: BTreeSet::new(),
        };
        let mut left_out = Vec::new();
        for (names, is_tracked) in [(&tracked, true), (&untracked, false)] {
            for name in names
                .split(|byte| *byte == 0)
                .filter(|name| !name.is_empty())
            {
                let file = PathBuf::from(os_string(name));
                let reason = copy
                    .copy(&file, is_tracked)
                    .map_err(|source| self.error(format!("{}: {source}", file.display())))?;
                match reason {
                    Some(reason) => left_out.push(format!("{} ({reason})", file.display())),
                    None if !is_tracked => unfinished.push(file.to_string_lossy().into_owned()),
                    None => {}
                }
            }
        }
        if !left_out.is_empty() {
            warn!(
                project = %self.folder.display(),
                count = left_out.len(),
                files = ?&left_out[..left_out.len().min(NAMES_IN_LOG)],
                "some files of the project were not copied for the job"
            );
        }
        Ok(unfinished)
    }

    /// Changed files that the owner told git not to look at.
    fn changed_unseen(&self) -> Result<Vec<String>> {
        let unseen: Vec<String> = names(&self.ask(&["ls-files", "-v", "-z"])?)
            .into_iter()
            .filter(|line| line.starts_with(|c: char| c == 'S' || c.is_ascii_lowercase()))
            .filter_map(|line| line.get(2..).map(str::to_owned))
            .filter(|file| fs::symlink_metadata(self.folder.join(file)).is_ok())
            .collect();
        if unseen.is_empty() {
            return Ok(unseen);
        }
        // An index that knows nothing of that.
        let own = self.index_of("HEAD")?;
        let mut changed = Vec::new();
        for files in unseen.chunks(NAMES_AT_ONCE) {
            let mut command = git(&self.folder);
            command.env("GIT_INDEX_FILE", own.path().join("index"));
            command.env("GIT_LITERAL_PATHSPECS", "1");
            command.args(CHANGED).arg("--").args(files);
            changed.extend(names(&self.output(&mut command)?));
        }
        Ok(changed)
    }

    /// A temporary folder with the `index` of a commit.
    fn index_of(&self, commit: &str) -> Result<TempDir> {
        let own = tempfile::tempdir().map_err(|source| self.error(source.to_string()))?;
        let mut command = git(&self.folder);
        turn_off(&mut command, &self.hooks()?);
        command
            .env("GIT_INDEX_FILE", own.path().join("index"))
            .args(["read-tree", commit]);
        self.output(&mut command)?;
        Ok(own)
    }

    /// Names of the hooks in the owner's git settings. `core.hooksPath` does not
    /// turn those off.
    pub(crate) fn hooks(&self) -> Result<BTreeSet<String>> {
        let mut command = git(&self.folder);
        command.args(["config", "--name-only", "-z", "--get-regexp", "^hook\\."]);
        // Fails when there are none.
        let said = command.output().map_err(|source| self.no_git(&source))?;
        let name = |key: String| {
            let (name, _) = key.strip_prefix("hook.")?.rsplit_once('.')?;
            Some(name.to_owned())
        };
        Ok(names(&said.stdout).into_iter().filter_map(name).collect())
    }

    /// Which of `files` are ignored by the owner's own git settings, and not by
    /// the project's rules or because `base` has them. The agent cannot know
    /// about those.
    pub(crate) fn ignored_by_owner(
        &self,
        base: Option<&str>,
        files: &[String],
    ) -> Result<BTreeSet<String>> {
        let index = base.map(|base| self.index_of(base)).transpose()?;
        let files: Vec<&str> = files
            .iter()
            .map(String::as_str)
            .filter(|file| is_plain(Path::new(file)))
            .collect();
        let mut ignored = BTreeSet::new();
        let mut waiting = vec![&files[..]];
        // Git gives up at a name that it cannot look up, for example behind a
        // link. So ask again about halves, but not without end.
        for _ in 0..MOST_QUESTIONS {
            let Some(files) = waiting.pop() else { break };
            let list = input(&files.join("\0")).map_err(|source| self.error(source.to_string()))?;
            let mut command = git(&self.folder);
            if let Some(index) = &index {
                command.env("GIT_INDEX_FILE", index.path().join("index"));
            }
            command
                .args(["check-ignore", "--verbose", "-z", "--stdin"])
                .stdin(list);
            let said = command.output().map_err(|source| self.no_git(&source))?;
            // 1 means that there are none.
            if !matches!(said.status.code(), Some(0 | 1)) && files.len() > 1 {
                let (first, second) = files.split_at(files.len() / 2);
                waiting.extend([first, second]);
                continue;
            }
            ignored.extend(ignored_elsewhere(&said.stdout));
        }
        Ok(ignored)
    }

    fn last_commit(&self) -> Result<Option<String>> {
        let mut command = git(&self.folder);
        command.args(["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]);
        let output = command.output().map_err(|source| self.no_git(&source))?;
        Ok(output.status.success().then(|| trimmed(&output.stdout)))
    }

    /// Ask git about the project, with the owner's own settings: files that
    /// they ignore everywhere must not be copied either.
    fn ask(&self, args: &[&str]) -> Result<Vec<u8>> {
        self.output(git(&self.folder).args(args))
    }

    fn git_in(&self, copy: &Path, args: &[&str]) -> Result<Vec<u8>> {
        self.output(clean_git(copy).args(args))
    }

    fn output(&self, command: &mut Command) -> Result<Vec<u8>> {
        let output = command.output().map_err(|source| self.no_git(&source))?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            let said = String::from_utf8_lossy(&output.stderr);
            Err(self.error(format!("git refused: {}", said.trim())))
        }
    }

    fn no_git(&self, source: &io::Error) -> Error {
        self.error(format!("git could not be started: {source}"))
    }

    fn error(&self, reason: impl Into<String>) -> Error {
        Error::Project {
            folder: self.folder.clone(),
            reason: reason.into(),
        }
    }
}

struct FileCopy<'a> {
    from: &'a Path,
    into: &'a Path,
    folders: BTreeSet<PathBuf>,
}

impl FileCopy<'_> {
    /// Copy one file, or say why it stays behind. A file that is gone is not
    /// worth a word.
    fn copy(&mut self, file: &Path, is_tracked: bool) -> io::Result<Option<&'static str>> {
        if !is_plain(file) {
            return Ok(Some("unusual name"));
        }
        if !is_tracked && looks_secret(file) {
            return Ok(Some("may hold a secret"));
        }
        let from = self.from.join(file);
        let about = match fs::symlink_metadata(&from) {
            Ok(about) => about,
            Err(error) if is_gone(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let kind = about.file_type();
        if kind.is_dir() {
            return Ok(Some("another repository"));
        }
        if !kind.is_file() && !kind.is_symlink() {
            return Ok(Some("not an ordinary file"));
        }
        if !is_tracked && about.len() > LARGEST_UNTRACKED {
            return Ok(Some("large and not in git"));
        }
        if kind.is_symlink() && leads_out(file, &fs::read_link(&from)?) {
            return Ok(Some("link out of the project"));
        }
        if !self.make_folder_of(file)? {
            return Ok(Some("its folder is a link"));
        }
        let into = self.into.join(file);
        let copied = if kind.is_symlink() {
            fs::read_link(&from).and_then(|target| make_link(&target, &into))
        } else {
            fs::copy(&from, &into).map(drop)
        };
        match copied {
            Err(error) if is_gone(&error) => Ok(None),
            copied => copied.map(|()| None),
        }
    }

    /// Make the folders above `file`. Returns false if one of them is a link in
    /// the project, which could lead anywhere.
    fn make_folder_of(&mut self, file: &Path) -> io::Result<bool> {
        let mut above: Vec<&Path> = file.ancestors().skip(1).collect();
        above.pop(); // The project itself.
        for folder in above.into_iter().rev() {
            if self.folders.contains(folder) {
                continue;
            }
            if !fs::symlink_metadata(self.from.join(folder))?.is_dir() {
                return Ok(false);
            }
            let into = self.into.join(folder);
            match fs::create_dir(&into) {
                // Git can list `Docs/` and `docs/`, which may be one folder here.
                Err(error)
                    if error.kind() == io::ErrorKind::AlreadyExists
                        && fs::symlink_metadata(&into)?.is_dir() => {}
                made => made?,
            }
            self.folders.insert(folder.to_path_buf());
        }
        Ok(true)
    }
}

/// Names that `git check-ignore` said are ignored, but not by a `.gitignore` of
/// the project.
fn ignored_elsewhere(said: &[u8]) -> Vec<String> {
    let said: Vec<&[u8]> = said.split(|byte| *byte == 0).collect();
    let mut ignored = Vec::new();
    for line in said.chunks_exact(4) {
        let [rules, _, pattern, file] = [0, 1, 2, 3].map(|n| String::from_utf8_lossy(line[n]));
        let rules = Path::new(rules.as_ref());
        let is_project = rules.is_relative() && rules.ends_with(".gitignore");
        if !is_project && !pattern.starts_with('!') {
            ignored.push(file.into_owned());
        }
    }
    ignored
}

/// Whether a disk may take `name` for `.git`. Some ignore the case, characters
/// that nobody sees, or dots and spaces at the end, and some have short names.
fn is_dot_git(name: &OsStr) -> bool {
    let unseen = |c: char| matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}');
    let name = name.to_string_lossy().replace(unseen, "").to_lowercase();
    let name = name.split(':').next().unwrap_or_default();
    name.trim_end_matches(['.', ' ']) == ".git" || name.starts_with("git~")
}

/// Whether a name stays inside the project and out of its `.git`.
pub(crate) fn is_plain(file: &Path) -> bool {
    file.components()
        .all(|part| matches!(part, Component::Normal(name) if !is_dot_git(name)))
}

pub(crate) fn trimmed(output: &[u8]) -> String {
    String::from_utf8_lossy(output).trim().to_owned()
}

/// File names that git ended with a zero byte each.
pub(crate) fn names(listed: &[u8]) -> Vec<String> {
    listed
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

/// Whether the link `file` leads out of the project. In the copy, such a link
/// could lead back into the project itself.
pub(crate) fn leads_out(file: &Path, target: &Path) -> bool {
    let mut depth = file.components().count().saturating_sub(1);
    for part in target.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return true,
        }
    }
    false
}

pub(crate) fn is_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

/// Well-known names of files with keys and passwords. Best effort: git's ignore
/// rules keep most of them out already.
fn looks_secret(file: &Path) -> bool {
    const FOLDERS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube"];
    const NAMES: &[&str] = &[
        ".envrc",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        "credentials.json",
    ];
    const ENDINGS: &[&str] = &[".jks", ".kdbx", ".key", ".keystore", ".p12", ".pem", ".pfx"];
    const SSH_KEYS: &[&str] = &["id_dsa", "id_ecdsa", "id_ed25519", "id_rsa"];
    const EXAMPLES: &[&str] = &[".example", ".sample", ".template"];

    let lower = |part: &OsStr| part.to_string_lossy().to_ascii_lowercase();
    let name = file.file_name().map(lower).unwrap_or_default();
    let ends = |endings: &[&str]| endings.iter().any(|ending| name.ends_with(ending));
    file.iter()
        .any(|part| FOLDERS.contains(&lower(part).as_str()))
        || NAMES.contains(&name.as_str())
        || ends(ENDINGS)
        || (SSH_KEYS.iter().any(|key| name.starts_with(key)) && !ends(&[".pub"]))
        || ((ends(&[".env"]) || name.starts_with(".env.")) && !ends(EXAMPLES))
}

/// Git in `folder`, with nothing from our own environment that could point it
/// somewhere else, and nothing that starts another program.
pub(crate) fn git(folder: &Path) -> Command {
    let mut command = Command::new("git");
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GIT_") {
            command.env_remove(name);
        }
    }
    command
        .arg("-C")
        .arg(folder)
        .args(["-c", "core.fsmonitor=false"])
        .args(["-c", "core.hooksPath=/dev/null"])
        // These write next to the owner's index, whichever index is used.
        .args(["-c", "core.splitIndex=false"])
        .args(["-c", "index.sparse=false"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null());
    command
}

/// Keep `hooks` of the owner's git settings from running.
pub(crate) fn turn_off(command: &mut Command, hooks: &BTreeSet<String>) {
    command.env("GIT_CONFIG_COUNT", hooks.len().to_string());
    for (number, hook) in hooks.iter().enumerate() {
        command
            .env(
                format!("GIT_CONFIG_KEY_{number}"),
                format!("hook.{hook}.enabled"),
            )
            .env(format!("GIT_CONFIG_VALUE_{number}"), "false");
    }
}

/// `text` to read from. Git may answer before it has read everything, so a pipe
/// could get stuck.
pub(crate) fn input(text: &str) -> io::Result<File> {
    let mut file = tempfile::tempfile()?;
    file.write_all(text.as_bytes())?;
    file.rewind()?;
    Ok(file)
}

/// Git in a job's copy, without the owner's settings: those can name filters
/// and sign-in helpers. Files keep every byte, and are stored uncompressed
/// because that is much quicker.
fn clean_git(copy: &Path) -> Command {
    let mut command = git(copy);
    command
        .args(["-c", "core.autocrlf=false"])
        .args(["-c", "core.looseCompression=0"])
        .args(["-c", "gc.auto=0"])
        .args(["-c", "maintenance.auto=false"])
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

#[cfg(unix)]
fn os_string(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_string(bytes: &[u8]) -> OsString {
    String::from_utf8_lossy(bytes).into_owned().into()
}

#[cfg(unix)]
fn make_link(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn make_link(target: &Path, link: &Path) -> io::Result<()> {
    // Git does the same when it may not make links.
    fs::write(link, target.to_string_lossy().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_secret_files_are_recognised() {
        for name in [
            ".env",
            "app/.env.local",
            "deploy/prod.env",
            "certs/Server.PEM",
            "id_ed25519",
            ".aws/config",
            "home/.netrc",
        ] {
            assert!(looks_secret(Path::new(name)), "{name}");
        }
        for name in [
            ".env.example",
            "id_ed25519.pub",
            "src/environment.rs",
            "keys.rs",
            "docs/pem.md",
        ] {
            assert!(!looks_secret(Path::new(name)), "{name}");
        }
    }
}
