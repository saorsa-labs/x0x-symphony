//! What an owner sees of finished work, and what keeping it does.

#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic)]

use std::{
    error::Error,
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use tempfile::TempDir;
use x0x_symphony_core::{FinishedWork, Issue, IssueId, IssueState, Workspace, WorkspaceHandle};
use x0x_symphony_workspace::{Config, Manager, Project, Results, Review};

type TestResult = Result<(), Box<dyn Error>>;

/// Git as another person would run it, without this machine's settings.
fn git(folder: &Path, args: &[&str]) -> Result<String, Box<dyn Error>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(folder)
        .args(["-c", "user.name=Owner", "-c", "user.email=owner@localhost"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim_end().to_owned())
}

fn write(folder: &Path, file: &str, text: &str) -> TestResult {
    let path = folder.join(file);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(fs::write(path, text)?)
}

struct Job {
    _dir: TempDir,
    project: PathBuf,
    manager: Manager,
    handle: WorkspaceHandle,
}

impl Job {
    /// A project with some files, changed by `prepare`, and a job on it.
    fn start(prepare: impl FnOnce(&Path) -> TestResult) -> Result<Self, Box<dyn Error>> {
        let dir = TempDir::new()?;
        let project = dir.path().join("my app");
        fs::create_dir(&project)?;
        git(&project, &["init", "--quiet", "-b", "main"])?;
        for file in ["a.txt", "b.txt", "src/c.txt", "old/d.txt"] {
            write(&project, file, "one\ntwo\nthree\n")?;
        }
        git(&project, &["add", "."])?;
        git(&project, &["commit", "--quiet", "-m", "start"])?;
        prepare(&project)?;
        let config = Config::new(dir.path().join("jobs"))
            .with_project(Project::new(&project, 5))
            .with_results(dir.path().join("results"));
        let manager = Manager::new(config)?;
        let handle = manager.create_for_issue(&issue()?)?;
        Ok(Self {
            _dir: dir,
            project,
            manager,
            handle,
        })
    }

    fn results(&self) -> Results {
        self.manager.results().expect("results")
    }

    /// Hand over what differs in the copy, as the daemon would.
    fn finish(&self, files: &[&str]) -> TestResult {
        self.save(files)?;
        self.settle(true)
    }

    fn save(&self, files: &[&str]) -> TestResult {
        let work = FinishedWork {
            title: "Fix: the \"thing\"\n/ now".to_owned(),
            agent: "helper".to_owned(),
            summary: Some("Done.".to_owned()),
            files: files.iter().map(|file| (*file).to_owned()).collect(),
        };
        Ok(self.manager.save_work(&self.handle, work)?)
    }

    fn settle(&self, handed_over: impl Into<Option<bool>>) -> TestResult {
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let settled = Workspace::settle_work(&self.manager, &self.handle, handed_over.into());
        Ok(runtime.block_on(settled)?)
    }

    fn review(&self) -> Result<Review, Box<dyn Error>> {
        Ok(self
            .results()
            .review(&self.handle.issue_id)?
            .ok_or("no work")?)
    }

    fn keep(&self) -> Result<String, Box<dyn Error>> {
        let kept = self.results().keep(&self.handle.issue_id, None)?;
        Ok(kept.ok_or("no work")?.branch)
    }

    /// Everything about the project that must not change.
    fn state(&self) -> Result<String, Box<dyn Error>> {
        let mut state = String::new();
        for args in [
            &["status", "--porcelain=v2", "--branch"][..],
            &["ls-files", "-s"],
            &["for-each-ref"],
            &["count-objects", "-v"],
        ] {
            state += &git(&self.project, args)?;
        }
        Ok(state)
    }
}

fn issue() -> Result<Issue, Box<dyn Error>> {
    Ok(Issue::new(
        IssueId::new("XSY-1")?,
        "XSY-1",
        "Test",
        IssueState::new("todo")?,
        "now",
    )?)
}

fn changes(review: &Review) -> Vec<(&str, &str)> {
    review
        .files
        .iter()
        .map(|file| (file.change.as_str(), file.path.as_str()))
        .collect()
}

#[test]
fn work_is_seen_and_then_kept_on_a_branch() -> TestResult {
    let job = Job::start(|project| {
        write(project, "b.txt", "one\nmine\nthree\n")?;
        write(project, "note.txt", "mine")
    })?;
    let before = job.state()?;
    let copy = &job.handle.path;
    write(copy, "a.txt", "one\n2\nthree\n")?;
    write(copy, "b.txt", "one\nmine\nthree\nfour\n")?;
    write(copy, "tools/run.sh", "echo")?;
    fs::set_permissions(copy.join("tools/run.sh"), fs::Permissions::from_mode(0o755))?;
    symlink("../a.txt", copy.join("tools/link"))?;
    fs::remove_dir_all(copy.join("old"))?;
    write(copy, "old", "a file now")?;
    job.finish(&[
        "a.txt",
        "b.txt",
        "old",
        "old/d.txt",
        "tools/link",
        "tools/run.sh",
    ])?;

    assert!(job
        .keep()
        .expect_err("not seen yet")
        .to_string()
        .contains("review"));
    let review = job.review()?;
    assert_eq!(
        changes(&review),
        [
            ("changed", "a.txt"),
            ("changed", "b.txt"),
            ("added", "old"),
            ("deleted", "old/d.txt"),
            ("added", "tools/link"),
            ("added", "tools/run.sh"),
        ]
    );
    assert_eq!(review.files[0].lines, Some((1, 1)));
    assert!(review.diff.contains("-two\n+2\n"), "{}", review.diff);
    assert_eq!(review.notes.len(), 2, "{:?}", review.notes);
    assert!(review.notes[0].contains("already changed b.txt."));
    assert!(review.notes[1].contains("changes to note.txt."));
    assert_eq!(job.state()?, before, "looking changes nothing");

    let main = git(&job.project, &["rev-parse", "main"])?;
    let status = git(&job.project, &["status", "--porcelain"])?;
    let branch = job.keep()?;
    assert!(branch.starts_with("job/fix-the-thing-now-"), "{branch}");
    let about = git(
        &job.project,
        &["log", "-1", "--format=%P|%an|%s|%T", &branch],
    )?;
    let title = "Fix: the \"thing\" / now";
    assert_eq!(
        about,
        format!("{main}|helper (agent)|{title}|{}", review.version)
    );
    let mode = git(&job.project, &["ls-tree", &branch, "tools/run.sh"])?;
    assert!(mode.starts_with("100755"));
    let link = git(&job.project, &["show", &format!("{branch}:tools/link")])?;
    assert_eq!(link, "../a.txt");
    // Nothing else has moved.
    assert_eq!(
        git(&job.project, &["rev-parse", "HEAD", "main"])?,
        format!("{main}\n{main}")
    );
    assert_eq!(git(&job.project, &["status", "--porcelain"])?, status);

    // A second click, and a look afterwards.
    assert_eq!(job.keep()?, branch);
    assert_eq!(job.review()?.branch, Some(branch));
    assert!(job.results().discard(&job.handle.issue_id)?);
    assert!(!job.results().discard(&job.handle.issue_id)?);
    assert!(job.results().review(&job.handle.issue_id)?.is_none());
    Ok(())
}

#[test]
fn only_what_was_reviewed_is_kept() -> TestResult {
    let job = Job::start(|_| Ok(()))?;
    write(&job.handle.path, "a.txt", "good")?;
    job.finish(&["a.txt"])?;
    let seen = job.review()?.version;
    write(&job.handle.path, "a.txt", "bad")?;
    job.save(&["a.txt"])?;
    // Not handed over: the first stays.
    job.settle(false)?;
    assert_eq!(job.review()?.version, seen);
    job.finish(&["a.txt"])?;
    let id = &job.handle.issue_id;
    for expected in [None, Some(seen.as_str())] {
        assert!(job.results().keep(id, expected).is_err());
    }
    assert_ne!(job.review()?.version, seen);
    assert!(job.results().keep(id, Some(&seen)).is_err());
    assert_eq!(git(&job.project, &["branch", "--list", "job*"])?, "");
    job.keep()?;
    Ok(())
}

#[test]
fn an_interrupted_keep_is_finished_and_other_branches_are_safe() -> TestResult {
    let job = Job::start(|project| git(project, &["branch", "job"]).map(drop))?;
    write(&job.handle.path, "a.txt", "x")?;
    job.finish(&["a.txt"])?;
    job.review()?;
    let dir = job.project.parent().ok_or("parent")?.join("results");
    let place = fs::read_dir(&dir)?.next().ok_or("saved")??.path();
    let copy = dir.join("aside");
    let status = Command::new("cp")
        .arg("-R")
        .args([&place, &copy])
        .status()?;
    assert!(status.success());
    let first = job.keep()?;
    assert!(first.starts_with("job-fix"), "{first}");
    // As if the daemon had died right after making the branch.
    fs::remove_dir_all(&place)?;
    fs::rename(&copy, &place)?;
    assert_eq!(job.keep()?, first);
    // The owner has gone on with that branch, and the job is done again.
    git(&job.project, &["branch", "--force", &first, "main"])?;
    job.finish(&["a.txt"])?;
    job.review()?;
    assert_eq!(job.keep()?, format!("{first}-2"));
    Ok(())
}

#[test]
fn a_hostile_copy_gets_nothing_out() -> TestResult {
    let job = Job::start(|project| {
        write(project, "Case.txt", "x")?;
        git(project, &["add", "."])?;
        git(project, &["commit", "--quiet", "-m", "case"])?;
        Ok(())
    })?;
    let copy = &job.handle.path;
    let outside = TempDir::new()?;
    write(outside.path(), "secret", "secret")?;
    symlink(outside.path(), copy.join("way"))?;
    symlink("a.txt/../../..", copy.join("up"))?;
    symlink(".Git/config", copy.join("into"))?;
    symlink(".gi\u{200c}t/config", copy.join("into2"))?;
    symlink(".git\\config", copy.join("into4"))?;

    fs::hard_link(outside.path().join("secret"), copy.join("shared"))?;
    write(copy, "nested/.git/config", "x")?;
    symlink("../GIT~1/config", copy.join("nested/into3"))?;
    write(copy, ".github/workflows/x.yml", "on: push")?;
    let status = Command::new("mkfifo").arg(copy.join("pipe")).status()?;
    assert!(status.success());
    job.finish(&[
        "../my app/a.txt",
        "/etc/hosts",
        ".git/config",
        "sub/.GIT/config",
        "way",
        "way/secret",
        "up",
        "into",
        "into2",
        "into4",
        "nested/into3",
        "shared",
        "nested",
        "nested/",
        "pipe",
        "line\nbreak",
        "back\\slash",
        "case.TXT/x",
        ".github/workflows/x.yml",
    ])?;
    let review = job.review()?;
    assert_eq!(changes(&review), [("added", ".github/workflows/x.yml")]);
    assert!(!format!("{review:?}").contains("secret\""), "{review:?}");
    assert!(
        review.notes[0].starts_with("Tools may run"),
        "{:?}",
        review.notes
    );
    let left_out = |name: &str| {
        let start = format!("Left out: {name} (");
        review.notes.iter().any(|note| note.starts_with(&start))
    };
    for name in [
        "/etc/hosts",
        ".git/config",
        "way",
        "up",
        "into",
        "into2",
        "into4",
        "nested/into3",
        "shared",
        "nested",
        "pipe",
    ] {
        assert!(left_out(name), "{name}: {:?}", review.notes);
    }
    Ok(())
}

#[test]
fn the_projects_own_rules_hold() -> TestResult {
    let job = Job::start(|project| {
        write(
            project,
            ".gitattributes",
            "*.txt text eol=crlf\n*.bin filter=big\n*.odd filter=\n",
        )?;
        write(project, "x.bin", "x")?;
        // It would leave a trace if it ran.
        git(project, &["config", "filter.big.clean", "touch ran; cat"])?;

        git(project, &["-c", "filter.big.clean=cat", "add", "."])?;
        git(project, &["commit", "--quiet", "-m", "rules"])?;
        git(project, &["config", "core.safecrlf", "true"])?;
        git(project, &["config", "core.splitIndex", "true"])?;
        for hook in ["reference-transaction", "post-commit", "post-index-change"] {
            let hook = format!(".git/hooks/{hook}");
            write(project, &hook, "#!/bin/sh\ntouch hooked\n")?;
            fs::set_permissions(project.join(hook), fs::Permissions::from_mode(0o755))?;
        }
        git(project, &["config", "hook.my.one.command", "touch hooked"])?;
        for event in ["reference-transaction", "post-index-change"] {
            git(project, &["config", "--add", "hook.my.one.event", event])?;
        }
        Ok(())
    })?;
    let _ = fs::remove_file(job.project.join("ran"));
    write(&job.handle.path, "a.txt", "one\r\ntwo\n")?;
    // An empty filter must not shift what is said about the next file.
    write(&job.handle.path, "a.odd", "x")?;
    write(&job.handle.path, "x.bin", "y")?;
    // The agent cannot take a file out of the owner's rules.
    write(&job.handle.path, ".gitattributes", "")?;
    job.finish(&[".gitattributes", "a.odd", "a.txt", "x.bin"])?;
    let review = job.review()?;
    assert_eq!(
        changes(&review),
        [("changed", ".gitattributes"), ("changed", "a.txt")]
    );
    let kept_back = |note: &String| note.starts_with("Left out: x.bin");
    assert!(review.notes.iter().any(kept_back), "{:?}", review.notes);
    let branch = job.keep()?;
    assert_eq!(
        git(&job.project, &["show", &format!("{branch}:a.txt")])?,
        "one\ntwo"
    );
    for trace in ["ran", "hooked"] {
        assert!(!job.project.join(trace).exists(), "{trace}");
    }
    for file in fs::read_dir(job.project.join(".git"))? {
        let name = file?.file_name();
        assert!(!name.to_string_lossy().starts_with("sharedindex"));
    }
    // What was left out is still there, and the owner is told where.
    let review = job.review()?;
    let note = review.notes.iter().find(|note| kept_back(note));
    let (_, place) = note
        .and_then(|note| note.split_once("are in "))
        .ok_or("no place")?;
    let place = Path::new(place.trim_end_matches(')'));
    assert_eq!(fs::read_to_string(place)?, "y");
    // And nothing else is, but `a.odd`, which was left out too.
    let files = fs::read_dir(place.parent().ok_or("no folder")?)?;
    assert_eq!(files.count(), 2);
    let results = place.ancestors().nth(3).ok_or("no results")?;
    assert_eq!(fs::read_dir(results.join("temporary"))?.count(), 0);
    Ok(())
}

#[test]
fn a_project_without_commits_gets_its_first() -> TestResult {
    let job = Job::start(|project| {
        fs::remove_dir_all(project.join(".git"))?;
        git(project, &["init", "--quiet", "-b", "main"]).map(drop)
    })?;
    write(&job.handle.path, "new.txt", "x")?;
    job.finish(&["new.txt"])?;
    let review = job.review()?;
    assert_eq!(changes(&review), [("added", "new.txt")]);
    assert!(review.notes[0].contains("a.txt"), "{:?}", review.notes);
    let branch = job.keep()?;
    assert_eq!(git(&job.project, &["log", "--format=%P", &branch])?, "");
    Ok(())
}

#[test]
fn work_that_cannot_be_taken_says_so() -> TestResult {
    let job = Job::start(|_| Ok(()))?;
    write(&job.handle.path, "a.txt", "x")?;
    let many: Vec<String> = (0..2_001).map(|number| format!("f{number}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let error = job.save(&many).expect_err("too many").to_string();
    assert!(error.contains("2001 files"), "{error}");
    let error = job.review().expect_err("nothing to show").to_string();
    assert!(error.contains("still in"), "{error}");

    job.finish(&["a.txt"])?;
    assert!(job.review()?.notes.is_empty());
    job.save(&many).expect_err("too many");
    let error = job.keep().expect_err("not seen").to_string();
    assert!(error.contains("review the work"), "{error}");
    let notes = job.review()?.notes;
    assert!(notes[0].starts_with("This is not the latest"), "{notes:?}");
    // The commit has gone from the project.
    fs::remove_dir_all(job.project.join(".git"))?;
    git(&job.project, &["init", "--quiet"])?;
    let error = job.keep().expect_err("no base").to_string();
    assert!(error.contains("no longer"), "{error}");
    Ok(())
}

#[test]
fn the_newest_work_is_shown_once_it_is_handed_over() -> TestResult {
    let job = Job::start(|_| Ok(()))?;
    let id = &job.handle.issue_id;
    for (text, before) in [("one", None), ("two", Some("+one"))] {
        write(&job.handle.path, "a.txt", text)?;
        job.save(&["a.txt"])?;
        // Not while that is still under way.
        let shown = job.results().review(id)?;
        assert_eq!(shown.is_some(), before.is_some());
        let shown = shown.map(|review| review.diff).unwrap_or_default();
        assert!(shown.contains(before.unwrap_or_default()), "{shown}");
        assert!(job.results().discard(id).is_err());
        assert_eq!(job.results().keep(id, None).is_err(), before.is_some());
        // The tracker did not answer, so the handoff may have gone through.
        job.settle(None)?;
        assert!(job.review()?.diff.contains(&format!("+{text}")));
        job.save(&["a.txt"])?;
        job.settle(true)?;
    }
    let results = job.project.parent().ok_or("parent")?.join("results");
    let names: Vec<_> = fs::read_dir(results)?.collect::<Result<_, _>>()?;
    assert!(names.iter().all(|name| !name.path().ends_with(".new")));
    Ok(())
}

#[test]
fn what_the_agent_never_had_is_not_replaced() -> TestResult {
    let job = Job::start(|project| {
        // Not on the owner's disk, so not in the copy either.
        git(project, &["update-index", "--skip-worktree", "src/c.txt"])?;
        fs::remove_dir_all(project.join("src"))?;
        write(project, "mine.txt", "x")?;
        git(project, &["add", "mine.txt"]).map(drop)
    })?;
    let copy = &job.handle.path;
    write(copy, "src", "a file")?;
    write(copy, "A.TXT.d/x", "x")?;
    fs::remove_file(copy.join("mine.txt"))?;
    job.finish(&["A.TXT.d/x", "mine.txt", "src"])?;
    let review = job.review()?;
    assert_eq!(changes(&review), [("added", "A.TXT.d/x")]);
    let note = &review.notes[1];
    let start = "Left out: src (the project has a folder with this name;";
    assert!(note.starts_with(start), "{note}");
    Ok(())
}

#[test]
fn a_project_with_long_hashes_works() -> TestResult {
    let job = Job::start(|project| {
        fs::remove_dir_all(project.join(".git"))?;
        git(project, &["init", "--quiet", "--object-format=sha256"])?;
        git(project, &["add", "."])?;
        git(project, &["commit", "--quiet", "-m", "start"])?;
        write(project, "b.txt", "mine")
    })?;
    write(&job.handle.path, "a.txt", "x")?;
    fs::remove_file(job.handle.path.join("b.txt"))?;
    job.finish(&["a.txt", "b.txt"])?;
    let review = job.review()?;
    assert_eq!(
        changes(&review),
        [("changed", "a.txt"), ("deleted", "b.txt")]
    );
    assert!(
        review.notes[0].starts_with("The agent deleted b.txt,"),
        "{:?}",
        review.notes
    );
    job.keep()?;
    Ok(())
}

#[test]
fn windows_line_ends_stay_unless_the_project_says_otherwise() -> TestResult {
    let job = Job::start(|project| {
        write(project, "w.md", "one\r\ntwo\r\nthree\r\n")?;
        write(project, "[w].c", "one\r\ntwo\r\n")?;
        git(project, &["add", "."])?;
        write(project, ".gitattributes", "*.md text=auto\n")?;
        git(project, &["add", ".gitattributes"])?;
        git(project, &["commit", "--quiet", "-m", "windows"])?;
        git(project, &["config", "core.autocrlf", "true"]).map(drop)
    })?;
    write(&job.handle.path, "w.md", "one\r\n2\r\nthree\r\n")?;
    write(&job.handle.path, "[w].c", "1\r\ntwo\r\n")?;
    write(&job.handle.path, "new.md", "one\r\n")?;
    job.finish(&["[w].c", "new.md", "w.md"])?;
    let review = job.review()?;
    let lines: Vec<_> = review.files.iter().map(|file| file.lines).collect();
    assert_eq!(lines, [Some((1, 1)), Some((1, 0)), Some((1, 1))]);
    assert!(review.diff.contains("+one\n"), "{}", review.diff);
    Ok(())
}

#[test]
fn what_the_owner_ignores_or_hides_is_noticed() -> TestResult {
    let job = Job::start(|project| {
        write(project, ".git/info/exclude", "*.log\n")?;
        write(project, ".gitignore", "*.tmp\n")?;
        write(project, "kept.log", "one")?;
        git(project, &["add", "--force", "kept.log"])?;
        git(project, &["commit", "--quiet", "-m", "log"])?;
        symlink("src", project.join("way"))?;
        git(
            project,
            &["update-index", "--assume-unchanged", "a.txt", "b.txt"],
        )?;
        git(project, &["update-index", "--skip-worktree", "src/c.txt"])?;
        for file in ["a.txt", "src/c.txt"] {
            write(project, file, "mine")?;
        }
        git(project, &["mv", "old/d.txt", "d.txt"]).map(drop)
    })?;
    write(&job.handle.path, "a.txt", "mine and more")?;
    write(&job.handle.path, "x.log", "x")?;
    write(&job.handle.path, "kept.log", "x")?;
    // The owner meanwhile works on something else.
    git(&job.project, &["rm", "--quiet", "--cached", "kept.log"])?;
    fs::remove_file(job.handle.path.join("way"))?;
    write(&job.handle.path, "way/x", "x")?;
    write(&job.handle.path, "x.tmp", "x")?;
    // Git gives up at some names. The others must be looked up all the same.
    job.finish(&["../x", "/x", "a.txt", "kept.log", "way/x", "x.log", "x.tmp"])?;
    let review = job.review()?;
    assert_eq!(
        changes(&review),
        [
            ("changed", "a.txt"),
            ("changed", "kept.log"),
            ("added", "way/x"),
            ("added", "x.tmp")
        ]
    );
    let notes = review.notes.join("\n");
    for text in [
        "already changed a.txt.",
        "d.txt, old/d.txt, src/c.txt",
        "Left out: x.log (your own git settings ignore this)",
    ] {
        assert!(notes.contains(text), "{notes}");
    }
    assert!(!notes.contains("b.txt"), "{notes}");
    Ok(())
}

#[test]
fn names_that_git_or_the_disk_cannot_hold_are_named() -> TestResult {
    let job = Job::start(|project| {
        let object = git(project, &["rev-parse", "HEAD:a.txt"])?;
        for file in ["Docs/a", "docs/b"] {
            let entry = format!("100644,{object},{file}");
            git(project, &["update-index", "--add", "--cacheinfo", &entry])?;
        }
        git(project, &["commit", "--quiet", "-m", "twins"])?;
        git(project, &["checkout", "--quiet", "."]).map(drop)
    })?;
    let copy = &job.handle.path;
    for file in ["docs/c", "git~1", "new/.git./x"] {
        write(copy, file, "x")?;
    }
    symlink("a.txt", copy.join(".gitmodules"))?;
    job.finish(&[".gitmodules", "docs/c", "git~1", "new/.git./x"])?;
    let review = job.review()?;
    assert_eq!(changes(&review), [("added", "docs/c")]);
    for (name, reason) in [
        (".gitmodules", "git does not accept this name"),
        ("git~1", "unusual name"),
        ("new/.git./x", "unusual name"),
    ] {
        let start = format!("Left out: {name} ({reason}");
        let is_there = review.notes.iter().any(|note| note.starts_with(&start));
        assert!(is_there, "{:?}", review.notes);
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn a_locked_file_can_be_thrown_away() -> TestResult {
    let job = Job::start(|_| Ok(()))?;
    let file = job.handle.path.join("a.txt");
    write(&job.handle.path, "a.txt", "x")?;
    let flags = |flag| Command::new("chflags").arg(flag).arg(&file).status();
    assert!(flags("uchg")?.success());
    let finished = job.finish(&["a.txt"]);
    let discarded = job.results().discard(&job.handle.issue_id);
    assert!(flags("nouchg")?.success());
    finished?;
    assert!(discarded?);
    Ok(())
}
