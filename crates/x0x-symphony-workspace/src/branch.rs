//! Building a branch from saved work, with git in the owner's project.
//!
//! The project's folder, index and current branch are never touched. Its own
//! line-ending rules apply, but no hooks and no filters run.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use x0x_symphony_core::sha256_hex;

use crate::{
    error::{Error, Result},
    project::{self, git, names, trimmed, turn_off, Project, NAMES_AT_ONCE},
    results::{saved_work, Entry, FileChange, LeftOut, Now, Saved},
};

const LONGEST_DIFF: u64 = 1024 * 1024;
const LONGEST_NAME: usize = 40;
const SUBMODULE: &str = "160000";

/// Where new git objects go.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Objects {
    /// Away from the project, and deleted afterwards.
    Temporary,
    Project,
}

/// Runs git in the project with an index of its own.
pub(crate) struct Builder<'a> {
    project: &'a Project,
    saved: &'a Saved,
    files: PathBuf,
    /// For the index and other temporary files.
    own: PathBuf,
    objects: Objects,
    /// Hooks of the owner's git settings, which must not run.
    hooks: BTreeSet<String>,
    /// The commit or empty tree that the work is compared with.
    from: String,
}

/// The project's files with the work in them.
pub(crate) struct Build {
    pub(crate) tree: String,
    pub(crate) left_out: Vec<LeftOut>,
}

impl<'a> Builder<'a> {
    pub(crate) fn new(
        project: &'a Project,
        saved: &'a Saved,
        place: &Path,
        own: &Path,
        objects: Objects,
    ) -> Result<Self> {
        let mut builder = Self {
            project,
            saved,
            files: place.join("files"),
            own: own.to_path_buf(),
            objects,
            hooks: project.hooks()?,
            from: String::new(),
        };
        if objects == Objects::Temporary {
            builder.borrow_objects()?;
        }
        builder.from = match &saved.base {
            Some(base) => {
                let commit = format!("{base}^{{commit}}");
                builder
                    .text(&["rev-parse", "--verify", "--quiet", &commit])
                    .map_err(|_| {
                        work("the commit that this job started from is no longer in the project")
                    })?
            }
            None => builder.text(&["hash-object", "-t", "tree", "-w", "--stdin"])?,
        };
        Ok(builder)
    }

    /// Put the work on top of what the project had when the job started.
    pub(crate) fn build(&self) -> Result<Build> {
        self.run(self.git().args(["read-tree", &self.from]), None)?;
        let mut left_out = self.filtered()?;
        let (entries, refused) = self.fitting(&left_out)?;
        left_out.extend(refused);

        // What goes makes room for what comes.
        let (mut entries, there): (Vec<&Entry>, Vec<&Entry>) = entries
            .into_iter()
            .partition(|entry| entry.now == Now::Nothing);
        entries.extend(there);
        let as_is = self.with_own_line_ends(&entries)?;
        let mut list = String::new();
        for line in in_parallel(&entries, |entry| self.index_line(entry, &as_is)) {
            list.push_str(&line?);
        }
        let mut update = self.git();
        update.args(["update-index", "-z", "--index-info"]);
        self.run(&mut update, Some(&list))?;
        let listed = names(&self.run(self.git().args(["ls-files", "-z"]), None)?);
        let listed: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
        for entry in entries {
            if entry.now != Now::Nothing && !listed.contains(entry.path.as_str()) {
                left_out.push(LeftOut {
                    path: entry.path.clone(),
                    reason: "git does not accept this name".to_owned(),
                });
            }
        }
        let tree = self.text(&["write-tree"])?;
        Ok(Build { tree, left_out })
    }

    /// Store the contents of `entry`, and say so as `git update-index` wants it.
    fn index_line(&self, entry: &Entry, as_is: &BTreeSet<String>) -> Result<String> {
        let (mode, object) = match &entry.now {
            Now::Nothing => ("0", "0".repeat(self.from.len())),
            Now::Link(target) => {
                let mut command = self.git();
                command.args(["hash-object", "-w", "--stdin"]);
                ("120000", trimmed(&self.run(&mut command, Some(target))?))
            }
            Now::File { number, executable } => {
                let mode = if *executable { "100755" } else { "100644" };
                (
                    mode,
                    self.store(&entry.path, *number, as_is.contains(&entry.path))?,
                )
            }
        };
        Ok(format!("{mode} {object}\t{}\0", entry.path))
    }

    /// Store one file as `git add` would.
    fn store(&self, path: &str, number: usize, as_is: bool) -> Result<String> {
        let file = self.files.join(number.to_string());
        let contents = File::open(&file).map_err(|source| saved_work(&file, source))?;
        let mut command = self.git();
        command
            .args(["hash-object", "-w", "--stdin"])
            .stdin(contents);
        if as_is {
            command.arg("--no-filters");
        } else {
            command.arg(format!("--path={path}"));
        }
        Ok(trimmed(&self.output(command.output())?))
    }

    /// Files that were committed with Windows line ends. Unless the project says
    /// that they are text, `git add` leaves the line ends of those alone.
    fn with_own_line_ends(&self, entries: &[&Entry]) -> Result<BTreeSet<String>> {
        let files: Vec<&str> = entries
            .iter()
            .filter(|entry| matches!(entry.now, Now::File { .. }))
            .map(|entry| entry.path.as_str())
            .collect();
        let mut found = BTreeSet::new();
        for files in files.chunks(NAMES_AT_ONCE) {
            let mut command = self.git();
            command.env("GIT_LITERAL_PATHSPECS", "1");
            command.args(["ls-files", "--eol", "-z", "--"]).args(files);
            for line in names(&self.run(&mut command, None)?) {
                let Some((about, path)) = line.split_once('\t') else {
                    continue;
                };
                let rule = about
                    .split_once("attr/")
                    .map_or("", |(_, rule)| rule.trim());
                let is_committed_so = about.starts_with("i/crlf") || about.starts_with("i/mixed");
                if is_committed_so && (rule.is_empty() || rule.starts_with("text=auto")) {
                    found.insert(path.to_owned());
                }
            }
        }
        Ok(found)
    }

    /// Files that the project keeps through a filter, such as git LFS or
    /// git-crypt. Filters are programs, and without them the wrong thing would
    /// be stored.
    fn filtered(&self) -> Result<Vec<LeftOut>> {
        let mut paths = String::new();
        for entry in &self.saved.entries {
            if matches!(entry.now, Now::File { .. }) {
                paths.push_str(&entry.path);
                paths.push('\0');
            }
        }
        let mut found = BTreeSet::new();
        // As committed, and as the owner has it now.
        for place in [Some("--cached"), None] {
            let mut command = self.git();
            command.arg("check-attr").args(place);
            command.args(["-z", "--stdin", "filter"]);
            // Not with `names`, because a value can be empty.
            let said = self.run(&mut command, Some(&paths))?;
            let said: Vec<&[u8]> = said.split(|byte| *byte == 0).collect();
            for line in said.chunks_exact(3) {
                if line[2] != b"unspecified" && line[2] != b"unset" {
                    found.insert(String::from_utf8_lossy(line[0]).into_owned());
                }
            }
        }
        let left_out = |path| LeftOut {
            path,
            reason: "the project keeps it through a git filter".to_owned(),
        };
        Ok(found.into_iter().map(left_out).collect())
    }

    /// The entries that fit into the project, and those that do not.
    fn fitting(&self, skipped: &[LeftOut]) -> Result<(Vec<&'a Entry>, Vec<LeftOut>)> {
        let mut is_submodule = BTreeMap::new();
        for line in names(&self.run(self.git().args(["ls-files", "-s", "-z"]), None)?) {
            if let Some((about, path)) = line.split_once('\t') {
                is_submodule.insert(path.to_owned(), about.starts_with(SUBMODULE));
            }
        }
        let skipped: BTreeSet<&str> = skipped.iter().map(|one| one.path.as_str()).collect();
        let entries: Vec<&Entry> = self
            .saved
            .entries
            .iter()
            .filter(|entry| !skipped.contains(entry.path.as_str()))
            .collect();
        let gone: BTreeSet<&str> = entries
            .iter()
            .filter(|entry| entry.now == Now::Nothing)
            .map(|entry| entry.path.as_str())
            .collect();
        let mut there: BTreeSet<&str> = is_submodule
            .keys()
            .filter(|path| !gone.contains(path.as_str()))
            .flat_map(|path| with_folders(path))
            .collect();
        // Names that a disk may take for the same.
        let mut spellings: BTreeMap<String, &str> = there
            .iter()
            .map(|path| (path.to_lowercase(), *path))
            .collect();
        let mut fitting = Vec::new();
        let mut refused = Vec::new();
        for entry in entries {
            let path = entry.path.as_str();
            let mut refuse = |reason: String| {
                refused.push(LeftOut {
                    path: path.to_owned(),
                    reason,
                });
            };
            if with_folders(path).any(|part| is_submodule.get(part) == Some(&true)) {
                refuse("belongs to another repository".to_owned());
                continue;
            }
            if entry.now != Now::Nothing && !is_submodule.contains_key(path) {
                // Something else that stays, and that has this name or the name
                // of a folder above it.
                let twin = with_folders(path).find_map(|part| {
                    if there.contains(part) {
                        let is_file = is_submodule.contains_key(part);
                        return (part == path || is_file).then_some(part);
                    }
                    spellings.get(&part.to_lowercase()).copied()
                });
                if let Some(twin) = twin {
                    refuse(if twin == path {
                        "the project has a folder with this name".to_owned()
                    } else {
                        format!("{twin} is in its way")
                    });
                    continue;
                }
                there.extend(with_folders(path));
                spellings.extend(with_folders(path).map(|part| (part.to_lowercase(), part)));
            }
            fitting.push(entry);
        }
        Ok((fitting, refused))
    }

    /// Every file that `build` changes.
    pub(crate) fn files(&self, build: &Build) -> Result<Vec<FileChange>> {
        let ask = |what: &str| {
            let mut command = self.compare(build);
            let said = self.run(command.args([what, "-z"]), None);
            said.map(|said| names(&said))
        };
        let mut lines = BTreeMap::new();
        for line in ask("--numstat")? {
            let parts: Vec<&str> = line.splitn(3, '\t').collect();
            if let [added, removed, path] = parts[..] {
                let counts = added.parse().ok().zip(removed.parse().ok());
                lines.insert(path.to_owned(), counts);
            }
        }
        let files = ask("--name-status")?;
        let change = |status: &str| match status {
            "A" => "added",
            "D" => "deleted",
            _ => "changed",
        };
        Ok(files
            .chunks_exact(2)
            .map(|pair| FileChange {
                path: pair[1].clone(),
                change: change(&pair[0]).to_owned(),
                lines: lines.get(&pair[1]).copied().flatten(),
            })
            .collect())
    }

    /// The changes as text, and whether they were too long.
    pub(crate) fn diff(&self, build: &Build) -> Result<(String, bool)> {
        let mut child = self
            .compare(build)
            .arg("--patch")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|source| git_error(&source))?;
        let mut text = Vec::new();
        let read = child
            .stdout
            .take()
            .map(|output| output.take(LONGEST_DIFF + 1).read_to_end(&mut text));
        let cut = text.len() as u64 > LONGEST_DIFF;
        if cut {
            text.pop();
            let _ = child.kill();
        }
        let ended = child.wait();
        let ended = read
            .transpose()
            .and(ended)
            .map_err(|source| git_error(&source))?;
        if !cut && !ended.success() {
            return Err(work("git could not show the changes"));
        }
        Ok((String::from_utf8_lossy(&text).into_owned(), cut))
    }

    fn compare(&self, build: &Build) -> Command {
        let mut command = self.git();
        command
            .args(["diff-tree", "-r", "--no-renames", "--no-color"])
            .args(["--no-ext-diff", "--no-textconv"])
            .args([&self.from, &build.tree]);
        command
    }

    /// Commit `build` on a new branch, and return its name.
    pub(crate) fn commit(&self, build: &Build) -> Result<String> {
        let title = one_line(&self.saved.title);
        let message = format!("{title}\n\nJob: {}\n", one_line(&self.saved.issue));
        let mut command = self.git();
        command.args(["commit-tree", &build.tree, "-F", "-"]);
        if let Some(base) = &self.saved.base {
            command.args(["-p", base]);
        }
        let agent = one_line(&self.saved.agent).replace(['<', '>'], "");
        command
            .env("GIT_AUTHOR_NAME", format!("{agent} (agent)"))
            .env("GIT_AUTHOR_EMAIL", "agent@localhost");
        self.sign_as_owner(&mut command);
        let commit = trimmed(&self.run(&mut command, Some(&message))?);

        // A branch that is called `job` leaves no room for `job/...`.
        let has_job = self.text(&["rev-parse", "--verify", "--quiet", "refs/heads/job"]);
        let prefix = if has_job.is_ok() { "job-" } else { "job/" };
        let words = self.branch_words();
        for number in 1..10 {
            let branch = match number {
                1 => format!("{prefix}{words}"),
                _ => format!("{prefix}{words}-{number}"),
            };
            let name = format!("refs/heads/{branch}");
            if let Ok(there) = self.text(&["rev-parse", "--verify", "--quiet", &name]) {
                // From an attempt that was cut off.
                if self.is_same(&there, build) {
                    return Ok(branch);
                }
                continue;
            }
            let mut command = self.git();
            command.args(["update-ref", &name, &commit, ""]);
            self.sign_as_owner(&mut command);
            self.run(&mut command, None)?;
            return Ok(branch);
        }
        Err(work(format!(
            "there are too many branches like {prefix}{words}"
        )))
    }

    /// Whether `commit` is this work and nothing else.
    fn is_same(&self, commit: &str, build: &Build) -> bool {
        let tree = self.text(&["rev-parse", &format!("{commit}^{{tree}}")]);
        let parents = self.text(&["rev-parse", &format!("{commit}^@")]);
        let base = self.saved.base.as_deref().unwrap_or_default();
        tree.is_ok_and(|tree| tree == build.tree) && parents.is_ok_and(|parents| parents == base)
    }

    /// Words of the title and a part that belongs to this issue alone.
    fn branch_words(&self) -> String {
        let mut words = String::new();
        for word in self
            .saved
            .title
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|word| !word.is_empty())
        {
            if words.len() + word.len() > LONGEST_NAME {
                break;
            }
            words.push_str(&word.to_ascii_lowercase());
            words.push('-');
        }
        let issue = sha256_hex(self.saved.issue.as_bytes());
        format!("{words}{}", &issue[..8])
    }

    /// The owner's name if git knows one.
    fn sign_as_owner(&self, command: &mut Command) {
        if self.text(&["var", "GIT_COMMITTER_IDENT"]).is_err() {
            command
                .env("GIT_COMMITTER_NAME", "x0x-symphony")
                .env("GIT_COMMITTER_EMAIL", "x0x-symphony@localhost");
        }
    }

    /// Read the project's objects, but write new ones elsewhere.
    fn borrow_objects(&self) -> Result<()> {
        let mut ask = git(self.project.folder());
        ask.args([
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "objects",
        ]);
        let theirs = self.run(&mut ask, None)?;
        let info = self.objects_folder().join("info");
        fs::create_dir_all(&info)
            .and_then(|()| fs::write(info.join("alternates"), theirs))
            .map_err(|source| saved_work(&info, source))
    }

    fn objects_folder(&self) -> PathBuf {
        self.own.join("objects")
    }

    fn git(&self) -> Command {
        let mut command = git(self.project.folder());
        command
            .args(["-c", "core.protectHFS=true"])
            .args(["-c", "core.protectNTFS=true"])
            .args(["-c", "core.safecrlf=false"])
            .env("GIT_INDEX_FILE", self.own.join("index"));
        turn_off(&mut command, &self.hooks);
        if self.objects == Objects::Temporary {
            command.env("GIT_OBJECT_DIRECTORY", self.objects_folder());
        }
        command
    }

    fn text(&self, args: &[&str]) -> Result<String> {
        Ok(trimmed(&self.run(self.git().args(args), None)?))
    }

    fn run(&self, command: &mut Command, input: Option<&str>) -> Result<Vec<u8>> {
        let Some(input) = input else {
            return self.output(command.output());
        };
        let input = project::input(input).map_err(|source| saved_work(&self.own, source))?;
        self.output(command.stdin(input).output())
    }

    fn output(&self, output: std::io::Result<std::process::Output>) -> Result<Vec<u8>> {
        let output = output.map_err(|source| git_error(&source))?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        let said = String::from_utf8_lossy(&output.stderr);
        Err(Error::Project {
            folder: self.project.folder().to_path_buf(),
            reason: format!("git refused: {}", said.trim()),
        })
    }
}

/// Do `work` for every item, on several threads because each starts a program.
/// The results keep their order.
fn in_parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let share = items.len().div_ceil(threads).max(1);
    std::thread::scope(|scope| {
        let parts: Vec<_> = items
            .chunks(share)
            .map(|part| scope.spawn(|| part.iter().map(&work).collect::<Vec<R>>()))
            .collect();
        let finished = parts.into_iter().map(std::thread::ScopedJoinHandle::join);
        finished
            .flat_map(|part| part.unwrap_or_else(|panic| std::panic::resume_unwind(panic)))
            .collect()
    })
}

/// A path and the folders above it.
fn with_folders(path: &str) -> impl Iterator<Item = &str> {
    let folders = path.match_indices('/').map(|(end, _)| &path[..end]);
    folders.chain([path])
}

fn one_line(text: &str) -> String {
    let words: Vec<&str> = text
        .split(|c: char| c.is_control() || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .collect();
    words.join(" ")
}

fn git_error(source: &std::io::Error) -> Error {
    work(format!("git could not be used: {source}"))
}

fn work(reason: impl Into<String>) -> Error {
    Error::Work(reason.into())
}
