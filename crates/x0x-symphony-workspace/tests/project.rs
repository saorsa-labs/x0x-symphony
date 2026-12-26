//! Starting a job from a copy of the owner's project.

#![cfg(all(test, unix))]

use std::{
    error::Error,
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use tempfile::TempDir;
use x0x_symphony_core::{Issue, IssueId, IssueState, WorkspaceHandle};
use x0x_symphony_workspace::{Config, Manager, Project};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn git(folder: &Path, args: &[&str]) -> TestResult<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(folder)
        .args(["-c", "user.name=me", "-c", "user.email=me@localhost"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn write(folder: &Path, file: &str, text: &str) -> TestResult {
    let path = folder.join(file);
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    Ok(fs::write(path, text)?)
}

/// A project with three commits.
fn project(dir: &TempDir) -> TestResult<PathBuf> {
    let folder = dir.path().join("my app");
    fs::create_dir(&folder)?;
    git(&folder, &["init", "--quiet"])?;
    write(&folder, ".gitignore", "target/\n.env\n")?;
    for text in ["one", "two", "three"] {
        write(&folder, "src/main.txt", text)?;
        git(&folder, &["add", "."])?;
        git(&folder, &["commit", "--quiet", "-m", text])?;
    }
    Ok(folder)
}

fn manager(dir: &TempDir, project: Project) -> TestResult<Manager> {
    Ok(Manager::new(
        Config::new(dir.path().join("jobs")).with_project(project),
    )?)
}

fn start(manager: &Manager) -> TestResult<WorkspaceHandle> {
    let todo = IssueState::new("todo")?;
    let issue = Issue::new(
        IssueId::new("XSY-1")?,
        "XSY-1",
        "t",
        todo,
        "2026-12-26T12:00:00Z",
    )?;
    Ok(manager.create_for_issue(&issue)?)
}

#[test]
fn a_job_starts_from_the_project_as_it_is_now() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    write(&folder, "gone.txt", "x")?;
    git(&folder, &["add", "gone.txt"])?;
    fs::remove_file(folder.join("gone.txt"))?;
    write(&folder, "src/main.txt", "not committed yet")?;
    write(&folder, "run.sh", "#!/bin/sh\n")?;
    fs::set_permissions(folder.join("run.sh"), fs::Permissions::from_mode(0o755))?;
    symlink("src/main.txt", folder.join("link"))?;
    let before = git(&folder, &["status", "--porcelain"])?;

    let job = start(&manager(&dir, Project::new(&folder, 2))?)?;

    assert!(job.created_now);
    let copy = &job.path;
    assert_eq!(
        fs::read_to_string(copy.join("src/main.txt"))?,
        "not committed yet"
    );
    assert_eq!(fs::read_link(copy.join("link"))?, Path::new("src/main.txt"));
    assert!(!copy.join("gone.txt").exists());
    let mode = fs::metadata(copy.join("run.sh"))?.permissions().mode();
    assert_eq!(mode & 0o111, 0o111);
    // The start commit is exactly that, on top of the last two commits.
    let start = job.start_commit.ok_or("no start commit")?;
    assert_eq!(git(copy, &["rev-parse", "HEAD"])?, start);
    assert_eq!(git(copy, &["status", "--porcelain"])?, "");
    assert_eq!(
        git(copy, &["log", "--format=%s"])?,
        "Start of the job\nthree\ntwo"
    );

    // Work in the copy stays there.
    write(copy, "src/main.txt", "the agent's")?;
    assert_eq!(
        fs::read_to_string(folder.join("src/main.txt"))?,
        "not committed yet"
    );
    assert_eq!(git(&folder, &["status", "--porcelain"])?, before);
    Ok(())
}

#[test]
fn secrets_and_settings_stay_behind() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    for file in [".env", "target/app", "server.pem", "sub/.env.local"] {
        write(&folder, file, "secret")?;
    }
    fs::write(folder.join("big.bin"), vec![0; 10 * 1024 * 1024 + 1])?;
    write(&folder, ".git/hooks/post-checkout", "exit 1")?;
    git(
        &folder,
        &["config", "remote.origin.url", "https://secret@example.com"],
    )?;
    git(&folder, &["branch", "private"])?;
    git(&folder, &["tag", "v1"])?;
    let other = folder.join("other");
    fs::create_dir(&other)?;
    git(&other, &["init", "--quiet"])?;
    write(&other, "file", "x")?;
    // Git still tracks `linked/file`, which now leads out of the project.
    write(&folder, "linked/file", "x")?;
    git(&folder, &["add", "linked/file"])?;
    fs::remove_dir_all(folder.join("linked"))?;
    let outside = TempDir::new()?;
    write(outside.path(), "file", "secret")?;
    symlink(outside.path(), folder.join("linked"))?;
    // In the copy, both would lead back into the project.
    symlink(folder.join("src"), folder.join("full"))?;
    symlink("../my app/src", folder.join("up"))?;

    let job = start(&manager(&dir, Project::new(&folder, 50))?)?;

    for left_out in [
        ".env",
        "target",
        "server.pem",
        "sub",
        "big.bin",
        "other",
        "linked",
        "full",
        "up",
    ] {
        let there = fs::symlink_metadata(job.path.join(left_out));
        assert!(there.is_err(), "{left_out}");
    }
    assert!(!job.path.join(".git/hooks").exists());
    assert!(!fs::read_to_string(job.path.join(".git/config"))?.contains("example.com"));
    let refs = git(&job.path, &["for-each-ref", "--format=%(refname)"])?;
    assert_eq!(refs, "refs/heads/job");
    assert!(!job.path.join(".git/FETCH_HEAD").exists());
    Ok(())
}

#[test]
fn folders_may_differ_only_in_case() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    for file in ["Docs/one", "docs/two"] {
        write(&folder, file, "x")?;
        let blob = git(&folder, &["hash-object", "-w", file])?;
        let entry = format!("100644,{blob},{file}");
        git(&folder, &["update-index", "--add", "--cacheinfo", &entry])?;
    }
    assert!(git(&folder, &["ls-files"])?.contains("Docs/one\n"));
    assert!(git(&folder, &["ls-files"])?.contains("docs/two\n"));
    let job = start(&manager(&dir, Project::new(&folder, 0))?)?;
    assert!(job.path.join("Docs/one").exists() && job.path.join("docs/two").exists());
    Ok(())
}

#[test]
fn history_can_be_left_out() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    // A project without any commit has none to copy.
    let empty = dir.path().join("new");
    fs::create_dir(&empty)?;
    git(&empty, &["init", "--quiet"])?;
    write(&empty, "file", "x")?;
    for project in [Project::new(&folder, 0), Project::new(&empty, 50)] {
        let manager = manager(&dir, project)?;
        let job = start(&manager)?;
        assert_eq!(git(&job.path, &["log", "--format=%s"])?, "Start of the job");
        manager.destroy_workspace(job)?;
    }
    Ok(())
}

#[test]
fn a_copy_with_history_is_not_used_once_it_may_not_have_any() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    let with = manager(&dir, Project::new(&folder, 50))?;
    let without = manager(&dir, Project::new(&folder, 50).without_history())?;
    let job = start(&with)?;
    let refused = start(&without).err().ok_or("it was used")?.to_string();
    assert!(refused.contains("Make a new job"), "{refused}");
    assert!(start(&manager(&dir, Project::new(&folder, 0))?).is_ok());
    assert!(job.path.exists(), "the work so far stays");
    with.destroy_workspace(job)?;
    start(&without)?;
    assert!(!start(&without)?.created_now, "its own copy goes on");
    assert!(!start(&with)?.created_now);
    Ok(())
}

#[test]
fn a_worktree_can_be_a_project() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    let tree = dir.path().join("tree");
    let name = tree.to_str().ok_or("path")?;
    git(
        &folder,
        &["worktree", "add", "--quiet", "--detach", name, "HEAD~1"],
    )?;
    let job = start(&manager(&dir, Project::new(&tree, 50))?)?;
    assert_eq!(fs::read_to_string(job.path.join("src/main.txt"))?, "two");
    assert!(job.path.join(".git").is_dir());
    Ok(())
}

#[test]
fn a_retry_goes_on_in_the_same_copy() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    let manager = manager(&dir, Project::new(&folder, 50))?;
    // Left by a crash, halfway through a copy.
    write(&dir.path().join("jobs"), ".staging/XSY-1/half", "x")?;
    let first = start(&manager)?;
    assert!(!first.path.join("half").exists());
    write(&first.path, "work", "x")?;
    // The agent cannot move the start by moving the branch.
    git(&first.path, &["add", "."])?;
    git(&first.path, &["commit", "--quiet", "-m", "work"])?;

    let again = start(&manager)?;
    assert!(!again.created_now);
    assert!(again.path.join("work").exists());
    assert_eq!(again.start_commit, first.start_commit);
    let scan = manager.list_workspace_directories()?;
    assert_eq!(scan.workspaces.len(), 1);
    assert!(scan.refused.is_empty(), "{:?}", scan.refused);

    manager.destroy_workspace(again)?;
    assert!(!dir.path().join("jobs/.starts/XSY-1").exists());
    Ok(())
}

#[test]
fn only_the_top_of_a_separate_repository_is_a_project() -> TestResult {
    let dir = TempDir::new()?;
    let folder = project(&dir)?;
    for wrong in [
        folder.join("src"),
        folder.join("missing"),
        folder.join(".git"),
        dir.path().to_path_buf(),
    ] {
        assert!(
            manager(&dir, Project::new(&wrong, 50)).is_err(),
            "{wrong:?}"
        );
    }
    let inside = Config::new(folder.join("jobs")).with_project(Project::new(&folder, 50));
    assert!(Manager::new(inside).is_err());
    Ok(())
}
