//! Finished work, and what its owner does with it.
//!
//! No git object that an agent made leaves its copy: only plain files and a
//! list of names do. Everything here runs git in the owner's project only.

use std::{
    collections::BTreeSet,
    fmt::Write,
    fs::{self, File},
    io,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::{Deserialize, Serialize};
use tempfile::TempDir;
use x0x_symphony_core::{sha256_hex, FinishedWork, IssueId};

use crate::{
    branch::{Builder, Objects},
    error::{Error, Result},
    manager::create_dir_private,
    project::{is_gone, is_plain, leads_out, Project, Start},
};

/// More than this stays in the job's copy. Every file costs a run of git.
const MOST_FILES: usize = 2_000;
const MOST_BYTES: u64 = 200 * 1024 * 1024;
const RECORD: &str = "work.json";
/// Names in one note.
const NAMES_IN_NOTE: usize = 20;

/// Finished work that waits for its owner, outside the agent's reach.
#[derive(Clone, Debug)]
pub struct Results {
    folder: PathBuf,
    project: Project,
    /// One thing at a time. Holds the names of work that is being handed over.
    busy: Arc<Mutex<BTreeSet<PathBuf>>>,
}

/// What is saved for one issue, next to the contents of its files.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Saved {
    pub(crate) issue: String,
    pub(crate) title: String,
    pub(crate) agent: String,
    summary: Option<String>,
    pub(crate) base: Option<String>,
    unfinished: Vec<String>,
    pub(crate) entries: Vec<Entry>,
    left_out: Vec<LeftOut>,
    /// Why there is nothing here to show.
    problem: Option<String>,
    /// What the owner saw last.
    reviewed: Option<String>,
    kept: Option<Kept>,
}

/// One name that differs from the start of the job.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Entry {
    pub(crate) path: String,
    pub(crate) now: Now,
}

/// What is there now.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Now {
    /// The contents are in the file with this number.
    File {
        number: usize,
        executable: bool,
    },
    Link(String),
    Nothing,
}

/// A change that stays behind.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct LeftOut {
    pub(crate) path: String,
    pub(crate) reason: String,
}

/// What a job changed in the owner's project.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Review {
    /// Title of the issue.
    pub title: String,
    /// Who did the work.
    pub agent: String,
    /// What the agent said at the end.
    pub summary: Option<String>,
    /// Stands for exactly these changes. [`Results::keep`] can insist on it.
    pub version: String,
    /// Every file that would change.
    pub files: Vec<FileChange>,
    /// The changes as git shows them.
    pub diff: String,
    /// Whether `diff` was too long to give in full.
    pub diff_cut: bool,
    /// What the owner should know before deciding.
    pub notes: Vec<String>,
    /// The branch that holds the work, once it was kept. The changes are not
    /// given with it.
    pub branch: Option<String>,
}

/// One changed file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FileChange {
    /// Its name in the project.
    pub path: String,
    /// `added`, `changed` or `deleted`.
    pub change: String,
    /// Lines added and removed. `None` when it is not text.
    pub lines: Option<(u64, u64)>,
}

/// Work that is now on a branch of the owner's project.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Kept {
    /// The new branch.
    pub branch: String,
    /// How many files it changes.
    pub files: usize,
}

impl Results {
    /// Finished work in `folder`, done on copies of `project`.
    #[must_use]
    pub fn new(folder: impl Into<PathBuf>, project: Project) -> Self {
        Self {
            folder: folder.into(),
            project,
            busy: Arc::default(),
        }
    }

    /// Show the work for `issue`. The project is only read. `None` when this
    /// machine has no work for it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Work`] when the work cannot be shown as things
    /// are now.
    pub fn review(&self, issue: &IssueId) -> Result<Option<Review>> {
        let busy = self.lock();
        let Some((place, mut saved, newer)) = self.load(issue, &busy)? else {
            return Ok(None);
        };
        let mut review = Review {
            title: saved.title.clone(),
            agent: saved.agent.clone(),
            summary: saved.summary.clone(),
            ..Review::default()
        };
        if let Some(kept) = &saved.kept {
            review.branch = Some(kept.branch.clone());
            review.notes = what_stays_behind(&saved);
            review.notes.extend(newer);
            return Ok(Some(review));
        }
        let own = self.own_folder()?;
        let builder = Builder::new(
            &self.project,
            &saved,
            &place,
            own.path(),
            Objects::Temporary,
        )?;
        let build = builder.build()?;
        review.files = builder.files(&build)?;

        (review.diff, review.diff_cut) = builder.diff(&build)?;
        let mut shown = saved.clone();
        shown.leave_out(&place, build.left_out);
        review.notes = notes(&shown, &review.files);
        review.notes.extend(newer);
        review.version.clone_from(&build.tree);
        saved.reviewed = Some(build.tree);
        saved.write(&place)?;
        Ok(Some(review))
    }

    /// Put the work for `issue` on a new branch of the project. Its folder, index
    /// and current branch stay as they are.
    ///
    /// Only what the owner has seen is kept: `expected` is the
    /// [`Review::version`] to insist on, or else that of the last review.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Work`] when the work was not reviewed, has changed
    /// since, or cannot be kept as things are now.
    pub fn keep(&self, issue: &IssueId, expected: Option<&str>) -> Result<Option<Kept>> {
        let busy = self.lock();
        let Some((place, mut saved, _)) = self.load(issue, &busy)? else {
            return Ok(None);
        };
        if busy.contains(&self.places(issue).1) {
            return Err(being_handed_over());
        }
        if let Some(kept) = saved.kept {
            return Ok(Some(kept));
        }
        let Some(expected) = expected.or(saved.reviewed.as_deref()) else {
            return Err(Error::Work("review the work before you keep it".to_owned()));
        };
        let own = self.own_folder()?;
        let builder = Builder::new(&self.project, &saved, &place, own.path(), Objects::Project)?;
        let build = builder.build()?;
        if build.tree != expected {
            return Err(Error::Work(
                "the work is not what you reviewed; review it again".to_owned(),
            ));
        }
        let files = builder.files(&build)?.len();
        if files == 0 {
            return Err(Error::Work("the work changes no files".to_owned()));
        }
        let branch = builder.commit(&build)?;
        let kept = Kept { branch, files };
        saved.kept = Some(kept.clone());
        let left_out: BTreeSet<&str> = build.left_out.iter().map(|one| one.path.as_str()).collect();
        let on_branch: Vec<PathBuf> = saved
            .entries
            .iter()
            .filter(|entry| !left_out.contains(entry.path.as_str()))
            .filter_map(|entry| entry.contents(&place))
            .collect();
        saved.leave_out(&place, build.left_out);
        saved.entries.clear();
        saved.write(&place)?;
        for file in on_branch {
            let _ = fs::remove_file(file); // They go with the rest at the latest.
        }
        Ok(Some(kept))
    }

    /// Delete the saved work for `issue`. Returns false when there is none.
    ///
    /// # Errors
    ///
    /// Returns an error when it cannot be deleted.
    pub fn discard(&self, issue: &IssueId) -> Result<bool> {
        let busy = self.lock();
        let (current, new) = self.places(issue);
        let was_there = current.exists() || new.exists();
        if busy.contains(&new) {
            return Err(being_handed_over());
        }
        remove(&new)?;
        remove(&current)?;
        Ok(was_there)
    }

    /// Save what differs from `start` in `copy`, until [`Self::settle`].
    pub(crate) fn save(
        &self,
        issue: &IssueId,
        copy: &Path,
        start: &str,
        work: FinishedWork,
    ) -> Result<()> {
        let mut busy = self.lock();
        let (current, place) = self.places(issue);
        // Older work whose handoff may have gone through is not lost by this.
        if matches!(read(&place), Ok(Some(Saved { problem: None, .. }))) {
            replace(&current, &place)?;
        }
        remove(&place)?;
        fs::create_dir_all(&self.folder)
            .and_then(|()| create_dir_private(&place))
            .and_then(|()| create_dir_private(&place.join("files")))
            .map_err(|source| saved_work(&place, source))?;
        let start = serde_json::from_str::<Start>(start);
        let mut saved = Saved {
            issue: issue.as_str().to_owned(),
            title: work.title,
            agent: work.agent,
            summary: work.summary,
            ..Saved::default()
        };
        let problem = match start {
            Ok(start) => {
                saved.base = start.base;
                saved.unfinished = start.unfinished;
                let files = saved.without_ignored(&self.project, work.files);
                files
                    .and_then(|files| saved.take_files(copy, &place.join("files"), files))
                    .unwrap_or_else(|error| Some(error.to_string()))
            }
            Err(_) => Some("it was started by an older version".to_owned()),
        };
        saved.problem = problem.map(|problem| {
            format!(
                "the work was not saved: {problem}. It is still in {}",
                copy.display()
            )
        });
        if saved.problem.is_some() {
            remove(&place.join("files"))?;
        }
        saved.write(&place)?;
        if let Some(problem) = saved.problem {
            // The owner has to see that what they reviewed is not the latest.
            if let Some(mut older) = read(&current)? {
                older.reviewed = None;
                older.write(&current)?;
            }
            return Err(Error::Work(problem));
        }
        busy.insert(place);
        Ok(())
    }

    /// Let the owner see what was saved last, or drop it if the work was not
    /// handed over. If that is not known, it is shown too.
    pub(crate) fn settle(&self, issue: &IssueId, handed_over: Option<bool>) -> Result<()> {
        let mut busy = self.lock();
        let (current, new) = self.places(issue);
        busy.remove(&new);
        match handed_over {
            Some(true) if new.exists() => replace(&current, &new),
            Some(false) => remove(&new),
            _ => Ok(()),
        }
    }

    /// Where settled work is, and where work is that was just saved.
    fn places(&self, issue: &IssueId) -> (PathBuf, PathBuf) {
        let name = sha256_hex(issue.as_str().as_bytes());
        let new = self.folder.join(format!("{name}.new"));
        (self.folder.join(name), new)
    }

    /// The work to show, where it is, and what to say if there is newer work
    /// that could not be saved.
    fn load(
        &self,
        issue: &IssueId,
        busy: &BTreeSet<PathBuf>,
    ) -> Result<Option<(PathBuf, Saved, Option<String>)>> {
        let (current, new) = self.places(issue);
        // Still here after a crash or an error during its handoff.
        let newer = if busy.contains(&new) {
            None
        } else {
            read(&new)?
        };
        let problem = match newer {
            Some(Saved {
                problem: Some(problem),
                ..
            }) => problem,
            Some(saved) => {
                replace(&current, &new)?;
                return Ok(Some((current, saved, None)));
            }
            None => return Ok(read(&current)?.map(|saved| (current, saved, None))),
        };
        match read(&current)? {
            Some(saved) => {
                let note = format!("This is not the latest: {problem}");
                Ok(Some((current, saved, Some(note))))
            }
            None => Err(Error::Work(problem)),
        }
    }

    /// A folder for temporary files. A crash may have left some of those.
    fn own_folder(&self) -> Result<TempDir> {
        let all = self.folder.join("temporary");
        remove(&all)?;
        create_dir_private(&all)
            .and_then(|()| tempfile::tempdir_in(&all))
            .map_err(|source| saved_work(&all, source))
    }

    fn lock(&self) -> MutexGuard<'_, BTreeSet<PathBuf>> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Saved {
    fn write(&self, place: &Path) -> Result<()> {
        let record = place.join(RECORD);
        let write = || {
            let mut file = tempfile::NamedTempFile::new_in(place)?;
            serde_json::to_writer(&mut file, self)?;
            file.persist(&record)?;
            Ok(())
        };
        write().map_err(|source| saved_work(&record, source))
    }

    /// These `files` without what the owner's own git settings ignore.
    fn without_ignored(
        &mut self,
        project: &Project,
        files: Vec<String>,
    ) -> Result<BTreeSet<String>> {
        let ignored = project.ignored_by_owner(self.base.as_deref(), &files)?;
        if !ignored.is_empty() {
            let names: Vec<&str> = ignored.iter().map(String::as_str).collect();
            self.left_out.push(LeftOut {
                path: list(&names),
                reason: "your own git settings ignore this".to_owned(),
            });
        }
        let is_wanted = |file: &String| !ignored.contains(file);
        Ok(files.into_iter().filter(is_wanted).collect())
    }

    /// Add what does not fit into the project, and where in `place` it is.
    fn leave_out(&mut self, place: &Path, left_out: Vec<LeftOut>) {
        for mut one in left_out {
            let entry = self.entries.iter().find(|entry| entry.path == one.path);
            if let Some(file) = entry.and_then(|entry| entry.contents(place)) {
                let _ = write!(one.reason, "; its new contents are in {}", file.display());
            }
            self.left_out.push(one);
        }
        self.left_out.sort();
    }

    /// Take over the files with these `names`, or say why that is not possible.
    fn take_files(
        &mut self,
        copy: &Path,
        into: &Path,
        names: BTreeSet<String>,
    ) -> Result<Option<String>> {
        if names.len() > MOST_FILES {
            return Ok(Some(format!(
                "it changes {} files, and the most is {MOST_FILES}",
                names.len()
            )));
        }
        let mut bytes = 0;
        for (number, path) in names.into_iter().enumerate() {
            let taken = take(copy, &path, number, into, &mut bytes)
                .map_err(|source| saved_work(&copy.join(&path), source))?;
            if bytes > MOST_BYTES {
                return Ok(Some(format!(
                    "it is larger than {} MB",
                    MOST_BYTES / 1024 / 1024
                )));
            }
            match taken {
                Ok(now) => self.entries.push(Entry { path, now }),
                Err(reason) => self.left_out.push(LeftOut {
                    path,
                    reason: reason.to_owned(),
                }),
            }
        }
        Ok(None)
    }
}

impl Entry {
    /// Where in `place` the contents of the file are.
    fn contents(&self, place: &Path) -> Option<PathBuf> {
        match self.now {
            Now::File { number, .. } => Some(place.join("files").join(number.to_string())),
            _ => None,
        }
    }
}

fn read(place: &Path) -> Result<Option<Saved>> {
    let record = place.join(RECORD);
    match fs::read(&record) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        text => text
            .and_then(|text| serde_json::from_slice(&text).map_err(io::Error::from))
            .map(Some)
            .map_err(|source| saved_work(&record, source)),
    }
}

/// Take over one file of the agent's, or say why it stays behind.
fn take(
    copy: &Path,
    name: &str,
    number: usize,
    into: &Path,
    bytes: &mut u64,
) -> io::Result<std::result::Result<Now, &'static str>> {
    let file = Path::new(name);
    if name.ends_with('/') {
        return Ok(Err("another repository"));
    }
    if name.contains(is_odd) || !is_plain(file) {
        return Ok(Err("unusual name"));
    }
    // Through a link, a name could lead anywhere. Where the agent has put one in
    // place of a folder, the files that were there are gone.
    for folder in file.ancestors().skip(1) {
        match fs::symlink_metadata(copy.join(folder)) {
            Ok(about) if about.is_dir() => {}
            Err(error) if !is_gone(&error) => return Err(error),
            _ => return Ok(Ok(Now::Nothing)),
        }
    }
    let from = copy.join(file);
    let about = match fs::symlink_metadata(&from) {
        Ok(about) => about,
        Err(error) if is_gone(&error) => return Ok(Ok(Now::Nothing)),
        Err(error) => return Err(error),
    };
    let kind = about.file_type();
    if kind.is_dir() {
        // The file made room for a folder, whose files have their own names.
        let is_repository = fs::symlink_metadata(from.join(".git")).is_ok();
        return Ok(if is_repository {
            Err("another repository")
        } else {
            Ok(Now::Nothing)
        });
    }
    if kind.is_symlink() {
        let target = fs::read_link(&from)?;
        return Ok(match target.to_str() {
            Some(text) if !text.contains(is_odd) && stays_inside(file, &target) => {
                Ok(Now::Link(text.to_owned()))
            }
            _ => Err("link out of the project"),
        });
    }
    if !kind.is_file() {
        return Ok(Err("not an ordinary file"));
    }
    if is_shared(&about) {
        return Ok(Err("shares its contents with another file"));
    }
    *bytes += about.len();
    if *bytes > MOST_BYTES {
        return Ok(Err("too large")); // The caller gives up on all of it.
    }
    // Only the contents: with the flags of the file, nobody could delete it here.
    let copied = File::open(&from).and_then(|mut from| {
        let mut into = File::create_new(into.join(number.to_string()))?;
        io::copy(&mut from, &mut into)
    });
    match copied {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(Err("cannot be read")),
        copied => copied.map(|_| {
            Ok(Now::File {
                number,
                executable: is_executable(&about),
            })
        }),
    }
}

/// Characters that mean something else to other systems. The last one stands for
/// bytes that are not text.
fn is_odd(c: char) -> bool {
    c.is_control() || c == '\\' || c == '\u{fffd}'
}

/// Like [`leads_out`], but also refuses the way into `.git`, and to go up again
/// after going down: with the help of a second link, that can lead out.
fn stays_inside(file: &Path, target: &Path) -> bool {
    let mut parts = target.components().peekable();
    while parts
        .next_if(|part| matches!(part, Component::ParentDir | Component::CurDir))
        .is_some()
    {}
    parts.all(|part| is_plain(Path::new(part.as_os_str()))) && !leads_out(file, target)
}

#[cfg(unix)]
fn is_shared(about: &fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(about) > 1
}

#[cfg(not(unix))]
fn is_shared(_about: &fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn is_executable(about: &fs::Metadata) -> bool {
    std::os::unix::fs::PermissionsExt::mode(&about.permissions()) & 0o100 != 0
}

#[cfg(not(unix))]
fn is_executable(_about: &fs::Metadata) -> bool {
    false
}

/// What the owner should know before deciding.
fn notes(saved: &Saved, files: &[FileChange]) -> Vec<String> {
    let (deleted, changed): (Vec<&FileChange>, Vec<&FileChange>) =
        files.iter().partition(|file| file.change == "deleted");
    let names = |files: Vec<&'_ FileChange>| -> BTreeSet<String> {
        files.into_iter().map(|file| file.path.clone()).collect()
    };
    let (deleted, changed) = (names(deleted), names(changed));
    let mut both = Vec::new();
    let mut lost = Vec::new();
    let mut others = Vec::new();
    for file in &saved.unfinished {
        if changed.contains(file) {
            both.push(file.as_str());
        } else if deleted.contains(file) {
            lost.push(file.as_str());
        } else {
            others.push(file.as_str());
        }
    }
    let mut notes = Vec::new();
    if !lost.is_empty() {
        notes.push(format!(
            "The agent deleted {}, where you had uncommitted changes.",
            list(&lost)
        ));
    }
    if !both.is_empty() {
        notes.push(format!(
            "You had already changed {}. Your changes there from before the job are part of this.",
            list(&both)
        ));
    }
    if !others.is_empty() {
        notes.push(format!(
            "The agent also had your uncommitted changes to {}. They are not part of this.",
            list(&others)
        ));
    }
    let acting: Vec<&str> = changed
        .iter()
        .map(String::as_str)
        .filter(|file| can_act(file))
        .collect();
    if !acting.is_empty() {
        notes.push(format!(
            "Tools may run or obey {} without asking. Read the changes there with care.",
            list(&acting)
        ));
    }
    notes.extend(what_stays_behind(saved));
    notes
}

fn what_stays_behind(saved: &Saved) -> Vec<String> {
    let shown = saved.left_out.iter().take(NAMES_IN_NOTE);
    let mut notes: Vec<String> = shown
        .map(|one| format!("Left out: {} ({})", one.path, one.reason))
        .collect();
    if saved.left_out.len() > NAMES_IN_NOTE {
        let more = saved.left_out.len() - NAMES_IN_NOTE;
        notes.push(format!("Left out: {more} more"));
    }
    notes
}

fn list(names: &[&str]) -> String {
    let shown = names[..names.len().min(NAMES_IN_NOTE)].join(", ");
    match names.len().saturating_sub(NAMES_IN_NOTE) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// Well-known files that make a tool do something. Best effort: any code can.
fn can_act(file: &str) -> bool {
    const FOLDERS: &[&str] = &[
        ".cargo",
        ".circleci",
        ".claude",
        ".cursor",
        ".devcontainer",
        ".github",
        ".husky",
        ".idea",
        ".vscode",
    ];
    const NAMES: &[&str] = &[
        ".envrc",
        ".gitattributes",
        ".gitlab-ci.yml",
        ".gitmodules",
        ".mcp.json",
        ".pre-commit-config.yaml",
        "agents.md",
        "build.gradle",
        "build.rs",
        "claude.md",
        "conftest.py",
        "justfile",
        "lefthook.yml",
        "makefile",
        "package.json",
        "setup.py",
    ];
    let file = file.to_lowercase();
    let mut parts = file.rsplit('/');
    parts.next().is_some_and(|name| NAMES.contains(&name))
        || parts.any(|folder| FOLDERS.contains(&folder))
}

fn being_handed_over() -> Error {
    Error::Work("new work is just being handed over; try again".to_owned())
}

fn replace(old: &Path, new: &Path) -> Result<()> {
    remove(old)?;
    fs::rename(new, old).map_err(|source| saved_work(old, source))
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(source) if source.kind() != io::ErrorKind::NotFound => Err(saved_work(path, source)),
        _ => Ok(()),
    }
}

pub(crate) fn saved_work(path: &Path, source: io::Error) -> Error {
    Error::SavedWork {
        path: path.to_path_buf(),
        source,
    }
}
