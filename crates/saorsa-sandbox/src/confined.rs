//! Start an agent inside a [`StrictPolicy`] and stop everything it started.
//!
//! Killing a process group is not enough: a background process can leave the
//! group, lose its parent and carry on. The kernel, however, lets a sandboxed
//! process signal only processes from the same launch of the sandbox. So a
//! small shell helper starts inside the sandbox before the agent, and on stop
//! the runner asks it which processes it may signal. Those, and only those,
//! belong to the agent.
//!
//! The helper proves that it can *not* signal the runner before the agent
//! starts. Its pipes lose their names at the same moment, so the agent cannot
//! open them, and the runner sees at once if the helper dies.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use nix::{
    sys::{
        signal::{killpg, Signal},
        stat::Mode,
    },
    unistd::{mkfifo, Pid},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::unix::pipe,
    process::{Child, Command},
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

use crate::{CommandPlan, Error, Result, StopReport, StrictPolicy};

/// Runs first inside the sandbox. `$1` to `$3` are the helper's input, its
/// output and the start gate, `$4` is the helper; the rest is the agent's
/// command line. `set -m` gives the helper its own process group, so that it
/// survives the end of the agent's.
const LAUNCHER: &str = r#"
in=$1; out=$2; gate=$3; helper=$4; shift 4
set -m
/bin/sh -c "$helper" helper "$in" "$out" "$$" </dev/null >/dev/null 2>&1 &
set +m
IFS= read -r word <"$gate" || exit 126
[ "$word" = go ] || exit 126
exec "$@"
"#;

/// Reads "NUMBER SIGNAL pid pid ..." and answers "NUMBER pid pid ..." with the
/// pids it could signal. The number stops a late answer to one question from
/// being taken as the answer to the next.
/// Only the shell's own `kill` is used, so it needs no new process. If the
/// runner goes away, it ends the agent's process group (`$3`).
const HELPER: &str = r#"
trap '' HUP INT TERM
agent=$3
exec <"$1" >"$2"
echo "ready $$"
while IFS= read -r line; do
  set -- $line; number=$1; signal=$2; shift 2; reached=
  for pid in "$@"; do kill -"$signal" "$pid" 2>/dev/null && reached="$reached $pid"; done
  echo "$number$reached"
done
kill -KILL -"$agent" 2>/dev/null
"#;

const START_LIMIT: Duration = Duration::from_secs(10);
const ANSWER_LIMIT: Duration = Duration::from_secs(5);
const STOP_LIMIT: Duration = Duration::from_mins(1);
/// How many ids one question to the helper may hold.
const PIDS_AT_ONCE: usize = 256;
/// How many looks in a row must find nothing before a stop is confirmed.
const CLEAN_LOOKS: u32 = 3;
/// How many ids to go through beyond the newest one, at first and at most.
const IDS_AHEAD: u32 = 1000;
const MOST_IDS_AHEAD: u32 = 16_000;
/// Far less than it takes to start as many processes as there are ids: a
/// machine doing nothing else managed about 5,000 a second.
const LONGEST_LOOK: Duration = Duration::from_secs(8);
/// macOS hands out ids up to this one, then starts again.
const HIGHEST_PID: u32 = 99_999;

/// An agent running inside a strict sandbox.
#[derive(Debug)]
pub struct ConfinedChild {
    child: Child,
    group: Pid,
    ended: bool,
    helper: Helper,
}

impl Drop for ConfinedChild {
    fn drop(&mut self) {
        if !self.ended {
            let _ = killpg(self.group, Signal::SIGKILL);
        }
    }
}

impl ConfinedChild {
    /// Start `plan` inside `policy`. `control_dir` must be a folder that only
    /// this user can open and that the policy lets the agent read and write;
    /// it holds the pipes for the moment before the agent starts.
    ///
    /// The child's standard streams are pipes. The environment is exactly
    /// `plan.env`.
    ///
    /// # Errors
    ///
    /// Returns an error, with nothing left running, when the sandbox is not
    /// available, the command cannot start, or the helper could signal
    /// processes outside the sandbox.
    pub async fn launch(
        policy: &StrictPolicy,
        plan: &CommandPlan,
        control_dir: &Path,
    ) -> Result<Self> {
        let pipes = Pipes::create(control_dir)?;
        let mut args = vec!["-c".to_owned(), LAUNCHER.to_owned(), "launcher".to_owned()];
        args.extend(pipes.all().iter().map(|path| path.display().to_string()));
        args.push(HELPER.to_owned());
        args.push(plan.program.clone());
        args.extend(plan.args.iter().cloned());
        let launcher = CommandPlan::new("/bin/sh", args, plan.cwd.clone(), BTreeMap::new());
        let wrapped = policy.wrap(&launcher)?;
        let mut command = Command::new(&wrapped.program);
        command
            .args(&wrapped.args)
            .current_dir(&wrapped.cwd)
            .env_clear()
            .envs(&plan.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|source| Error::Exec { source })?;
        let group = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .map(Pid::from_raw)
            .ok_or_else(|| Error::protocol("the sandbox launcher exited at once"))?;
        let started = timeout(START_LIMIT, open_gate(&pipes))
            .await
            .unwrap_or_else(|_elapsed| {
                Err(Error::protocol("the sandbox helper did not start in time"))
            });
        if started.is_err() {
            release(&pipes).await;
        }
        // The names are gone before the agent's first instruction or, on
        // failure, before this returns.
        drop(pipes);
        let helper = match started {
            Ok(helper) => helper,
            Err(error) => {
                end_group(&mut child, group).await;
                return Err(error);
            }
        };
        Ok(Self {
            child,
            group,
            ended: false,
            helper,
        })
    }

    /// The agent's process, for its streams and exit status.
    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Ask the helper whether it is still there. An agent that killed it is
    /// trying to outlive a stop, or is broken; either way it should be stopped.
    pub async fn helper_answers(&mut self) -> bool {
        self.helper.signal("0", &[]).await.is_ok()
    }

    /// Kill the agent and everything it started, then check.
    ///
    /// Call it again if it was dropped before it answered: it goes on where it
    /// was.
    pub async fn stop(&mut self) -> StopReport {
        if !self.ended {
            end_group(&mut self.child, self.group).await;
            self.ended = true;
        }
        match timeout(STOP_LIMIT, self.helper.sweep()).await {
            Ok(Ok(swept)) => StopReport::Confirmed { swept },
            Ok(Err(error)) => StopReport::NotConfirmed {
                reason: error.to_string(),
            },
            Err(_elapsed) => StopReport::NotConfirmed {
                reason: "processes kept appearing or did not go away in time".to_owned(),
            },
        }
    }
}

/// Let a helper that still waits for the runner to open its pipes go on. It
/// then finds them closed and ends.
async fn release(pipes: &Pipes) {
    use std::os::unix::fs::OpenOptionsExt;
    let both = |path: &PathBuf| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(path)
    };
    let open: Vec<_> = pipes.all().into_iter().map(both).collect();
    sleep(Duration::from_millis(100)).await;
    drop(open);
}

/// Kill the agent's process group and collect the agent itself.
async fn end_group(child: &mut Child, group: Pid) {
    let _ = killpg(group, Signal::SIGKILL);
    let _ = timeout(ANSWER_LIMIT, child.wait()).await;
}

struct Pipes {
    input: PathBuf,
    output: PathBuf,
    gate: PathBuf,
}

impl Pipes {
    fn create(dir: &Path) -> Result<Self> {
        let pipes = Self {
            input: dir.join(".stop-in"),
            output: dir.join(".stop-out"),
            gate: dir.join(".start"),
        };
        for path in pipes.all() {
            mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)
                .map_err(|errno| Error::sandbox_io(path, errno.into()))?;
        }
        Ok(pipes)
    }

    fn all(&self) -> [&PathBuf; 3] {
        [&self.input, &self.output, &self.gate]
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        for path in self.all() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Wait for the helper, check that the sandbox holds it, then let the agent
/// start.
async fn open_gate(pipes: &Pipes) -> Result<Helper> {
    let output = pipe::OpenOptions::new()
        .open_receiver(&pipes.output)
        .map_err(|source| Error::sandbox_io(&pipes.output, source))?;
    let input = open_sender(&pipes.input).await?;
    let mut line = HelperLine {
        input,
        output: BufReader::new(output),
        questions: 0,
    };
    let ready = line.read().await?;
    let pid = ready
        .strip_prefix("ready ")
        .and_then(|pid| pid.parse().ok())
        .ok_or_else(|| Error::protocol("the sandbox helper gave no process id"))?;
    let me = std::process::id();
    if !line.signal("0", &[me]).await?.is_empty() {
        return Err(Error::SandboxUnavailable {
            backend: "strict".to_owned(),
            message: "a process inside the sandbox could signal one outside it".to_owned(),
        });
    }
    let mut gate = open_sender(&pipes.gate).await?;
    for path in pipes.all() {
        std::fs::remove_file(path).map_err(|source| Error::sandbox_io(path, source))?;
    }
    gate.write_all(b"go\n")
        .await
        .map_err(|source| Error::sandbox_io(&pipes.gate, source))?;
    Ok(line.serve(pid))
}

/// A pipe can only be opened for writing once the other side reads it.
async fn open_sender(path: &Path) -> Result<pipe::Sender> {
    loop {
        match pipe::OpenOptions::new().open_sender(path) {
            Ok(sender) => return Ok(sender),
            Err(error) if error.raw_os_error() == Some(nix::errno::Errno::ENXIO as i32) => {
                sleep(Duration::from_millis(2)).await;
            }
            Err(source) => return Err(Error::sandbox_io(path, source)),
        }
    }
}

/// The pipes to the helper.
struct HelperLine {
    input: pipe::Sender,
    output: BufReader<pipe::Receiver>,
    questions: u64,
}

struct Question {
    signal: &'static str,
    pids: Vec<u32>,
    answer: oneshot::Sender<Result<Vec<u32>>>,
}

impl HelperLine {
    async fn read(&mut self) -> Result<String> {
        let mut line = String::new();
        let read = timeout(ANSWER_LIMIT, self.output.read_line(&mut line))
            .await
            .map_err(|_elapsed| Error::protocol("the sandbox helper stopped answering"))?
            .map_err(|source| Error::protocol(format!("sandbox helper: {source}")))?;
        if read == 0 {
            return Err(Error::protocol("the sandbox helper was killed"));
        }
        Ok(line.trim_end().to_owned())
    }

    /// Ask the helper to signal `pids`; returns those the kernel allowed.
    async fn signal(&mut self, signal: &str, pids: &[u32]) -> Result<Vec<u32>> {
        self.questions += 1;
        let number = self.questions.to_string();
        let mut line = format!("{number} {signal}");
        // 0 and 1 mean something else to `kill`.
        for pid in pids.iter().filter(|pid| **pid > 1) {
            line.push(' ');
            line.push_str(&pid.to_string());
        }
        line.push('\n');
        timeout(ANSWER_LIMIT, self.input.write_all(line.as_bytes()))
            .await
            .map_err(|_elapsed| Error::protocol("the sandbox helper stopped answering"))?
            .map_err(|_source| Error::protocol("the sandbox helper was killed"))?;
        loop {
            let answer = self.read().await?;
            let mut words = answer.split_whitespace();
            if words.next() == Some(number.as_str()) {
                return Ok(words.filter_map(|pid| pid.parse().ok()).collect());
            }
        }
    }

    /// Keep the pipes in a task of their own. Whoever asks may give up half
    /// way, but a question is always written whole and its answer always read.
    /// After an error nothing more is asked, since the next line could be
    /// understood wrongly.
    fn serve(mut self, pid: u32) -> Helper {
        let (questions, mut waiting) = mpsc::channel::<Question>(1);
        tokio::spawn(async move {
            while let Some(question) = waiting.recv().await {
                let answer = self.signal(question.signal, &question.pids).await;
                let broken = answer.is_err();
                let _ = question.answer.send(answer);
                if broken {
                    break;
                }
            }
        });
        Helper { questions, pid }
    }
}

#[derive(Debug)]
struct Helper {
    questions: mpsc::Sender<Question>,
    pid: u32,
}

impl Helper {
    /// Ask the helper to signal `pids`; returns those the kernel allowed.
    async fn signal(&self, signal: &'static str, pids: &[u32]) -> Result<Vec<u32>> {
        if pids.is_empty() {
            return self.ask(signal, Vec::new()).await;
        }
        let mut reached = Vec::new();
        // In parts, so that a busy machine has time to answer each.
        for part in pids.chunks(PIDS_AT_ONCE) {
            reached.extend(self.ask(signal, part.to_vec()).await?);
        }
        Ok(reached)
    }

    async fn ask(&self, signal: &'static str, pids: Vec<u32>) -> Result<Vec<u32>> {
        let gone = || Error::protocol("the sandbox helper was killed");
        let (answer, answered) = oneshot::channel();
        let question = Question {
            signal,
            pids,
            answer,
        };
        self.questions
            .send(question)
            .await
            .map_err(|_closed| gone())?;
        answered.await.map_err(|_closed| gone())?
    }

    /// Kill until fresh looks find nothing but the helper.
    ///
    /// A process that keeps forking and exiting is never in a list by the time
    /// the list is used. But ids only go up, so everything newer than a list is
    /// ahead of it. Going through the ids ahead one by one must meet such a
    /// process, unless ids were handed out faster than they were gone through.
    /// The next look shows whether that happened; if so, the look proves
    /// nothing.
    async fn sweep(&self) -> Result<usize> {
        // One that takes a moment to go is found more than once.
        let mut swept = BTreeSet::new();
        let mut clean_looks = 0;
        let mut ahead = IDS_AHEAD;
        let mut since = Instant::now();
        let mut look = ProcessLook::take().await?;
        while clean_looks < CLEAN_LOOKS {
            let mine = [self.pid, std::process::id()];
            let listed: Vec<u32> = look
                .living
                .iter()
                .copied()
                .filter(|pid| !mine.contains(pid))
                .collect();
            let inside = self.signal("0", &listed).await?;
            if !inside.is_empty() {
                // Stop them all first, so none can start another while the
                // rest are being killed.
                self.signal("STOP", &inside).await?;
                swept.extend(self.signal("KILL", &inside).await?);
            }
            let next: Vec<u32> = look
                .next_ids(ahead)
                .filter(|pid| !mine.contains(pid))
                .collect();
            // The kernel protects everything outside. Ended processes elsewhere
            // can answer too, so this is a reason to look again but is not
            // counted.
            let caught = self.signal("KILL", &next).await?;
            let next_since = Instant::now();
            let newer = ProcessLook::take().await?;
            let caught = caught.into_iter().any(|pid| !look.still_ended(&newer, pid));
            // Each look uses at least one id, so none at all, or a very long
            // look, means that the ids may have gone all the way round.
            let used = look.ids_until(&newer);
            let complete = (1..ahead).contains(&used) && since.elapsed() < LONGEST_LOOK;
            if used >= ahead {
                ahead = (ahead * 2).min(MOST_IDS_AHEAD);
            }
            clean_looks = if complete && inside.is_empty() && !caught {
                clean_looks + 1
            } else {
                0
            };
            look = newer;
            since = next_since;
        }
        Ok(swept.len())
    }
}

/// Every process id at one moment.
struct ProcessLook {
    living: Vec<u32>,
    /// These have ended but were not collected yet. They run nothing.
    ended: BTreeSet<u32>,
    newest: u32,
}

impl ProcessLook {
    async fn take() -> Result<Self> {
        let child = Command::new("/bin/ps")
            .args(["-axo", "pid=,stat="])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| Error::sandbox_io("/bin/ps", source))?;
        let newest = child
            .id()
            .ok_or_else(|| Error::protocol("could not list processes"))?;
        let output = child
            .wait_with_output()
            .await
            .map_err(|source| Error::sandbox_io("/bin/ps", source))?;
        if !output.status.success() {
            return Err(Error::protocol("could not list processes"));
        }
        let mut look = Self {
            living: Vec::new(),
            ended: BTreeSet::new(),
            newest,
        };
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            let pid = fields.next().and_then(|pid| pid.parse().ok());
            match (pid, fields.next()) {
                (Some(pid), Some(state)) if state.starts_with('Z') => {
                    look.ended.insert(pid);
                }
                (Some(pid), Some(_)) => look.living.push(pid),
                _ => {}
            }
        }
        Ok(look)
    }

    /// Whether `pid` had ended here and in a later look. Some programs never
    /// collect theirs, so it can stay for days.
    ///
    /// Its id could have been collected, given to a process of the agent, and
    /// have ended again in between. That can happen only once until the ids have
    /// gone round, so it cannot spoil several looks in a row.
    fn still_ended(&self, later: &Self, pid: u32) -> bool {
        self.ended.contains(&pid) && later.ended.contains(&pid)
    }

    /// The ids the system will hand out next. They wrap around.
    fn next_ids(&self, count: u32) -> impl Iterator<Item = u32> + '_ {
        (1..=count)
            .map(|step| (self.newest + step) % (HIGHEST_PID + 1))
            .filter(|pid| *pid > 1)
    }

    /// How many ids were handed out between this look and a later one.
    const fn ids_until(&self, later: &Self) -> u32 {
        (later.newest + HIGHEST_PID + 1 - self.newest) % (HIGHEST_PID + 1)
    }
}

#[cfg(all(test, target_os = "macos"))]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    struct Job {
        _root: tempfile::TempDir,
        dir: PathBuf,
        policy: StrictPolicy,
    }

    impl Job {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("tempdir");
            let dir = root.path().canonicalize().expect("real path");
            let policy = StrictPolicy::new().read_write(&dir).expect("policy");
            Self {
                _root: root,
                dir,
                policy,
            }
        }

        async fn start(&self, script: &str) -> Result<ConfinedChild> {
            let env = BTreeMap::from([("PATH".to_owned(), "/usr/bin:/bin".to_owned())]);
            let plan = CommandPlan::new(
                "/bin/sh",
                vec!["-c".to_owned(), script.to_owned()],
                self.dir.clone(),
                env,
            );
            ConfinedChild::launch(&self.policy, &plan, &self.dir).await
        }

        /// Wait for the agent to write `name`, then return its text.
        async fn written(&self, name: &str) -> String {
            for _ in 0..500 {
                if let Ok(text) = std::fs::read_to_string(self.dir.join(name)) {
                    if text.ends_with('\n') {
                        return text.trim().to_owned();
                    }
                }
                sleep(Duration::from_millis(10)).await;
            }
            panic!("the agent never wrote {name}");
        }
    }

    #[tokio::test]
    async fn only_what_stays_ended_is_passed_over() {
        let mut parent = Command::new("/usr/bin/perl")
            .args(["-e", "$|=1; if($p=fork){print \"$p\\n\"; sleep 60} exit 0"])
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("perl");
        let mut line = String::new();
        let mut output = BufReader::new(parent.stdout.take().expect("stdout"));
        output.read_line(&mut line).await.expect("a pid");
        let ended: u32 = line.trim().parse().expect("a pid");
        let mut first = ProcessLook::take().await.expect("ps");
        while !first.ended.contains(&ended) {
            sleep(Duration::from_millis(10)).await;
            first = ProcessLook::take().await.expect("ps");
        }
        assert!(!first.living.contains(&ended));
        let second = ProcessLook::take().await.expect("ps");
        assert!(first.still_ended(&second, ended));
        assert!(!first.still_ended(&second, std::process::id()));
        let before = ProcessLook {
            living: vec![ended],
            ended: BTreeSet::new(),
            newest: 1,
        };
        assert!(!before.still_ended(&second, ended), "it ran a moment ago");
    }

    async fn is_running(pid: &str) -> bool {
        ProcessLook::take()
            .await
            .expect("ps")
            .living
            .contains(&pid.parse().expect("pid"))
    }

    /// Leaves the process group and loses its parent, like a real daemon.
    const DETACH: &str = r#"perl -e 'use POSIX; if(!fork){POSIX::setsid(); if(!fork){open F,">pid"; print F "$$\n"; close F; exec "/bin/sleep","60"} exit 0} wait'"#;

    #[tokio::test]
    async fn streams_and_exit_status_reach_the_runner() {
        let job = Job::new();
        let mut child = job.start("cat; exit 3").await.expect("start");
        let mut stdin = child.child().stdin.take().expect("stdin");
        stdin.write_all(b"hello").await.expect("write");
        drop(stdin);
        let mut text = String::new();
        let mut stdout = child.child().stdout.take().expect("stdout");
        tokio::io::AsyncReadExt::read_to_string(&mut stdout, &mut text)
            .await
            .expect("read");
        assert_eq!(text, "hello");
        assert_eq!(child.child().wait().await.expect("wait").code(), Some(3));
        assert!(child.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn stop_finds_a_process_that_left_the_group() {
        let job = Job::new();
        let mut child = job
            .start(&format!("{DETACH}; sleep 60"))
            .await
            .expect("start");
        let pid = job.written("pid").await;
        assert!(is_running(&pid).await);
        let report = child.stop().await;
        assert!(
            matches!(report, StopReport::Confirmed { swept } if swept >= 1),
            "{report:?}"
        );
        assert!(!is_running(&pid).await);
    }

    #[tokio::test]
    async fn a_stop_that_was_dropped_can_be_finished() {
        let job = Job::new();
        let mut child = job
            .start(&format!("{DETACH}; sleep 60"))
            .await
            .expect("start");
        let pid = job.written("pid").await;
        // Give up at many different moments.
        for step in 0..40 {
            let _ = timeout(Duration::from_micros(step * 250), child.stop()).await;
        }
        let report = child.stop().await;
        assert!(report.is_confirmed(), "{report:?}");
        assert!(!is_running(&pid).await);
    }

    #[tokio::test]
    async fn stop_wins_against_processes_that_keep_forking() {
        let job = Job::new();
        // Five detached loops, each starting a new child all the time.
        let script = r#"perl -e 'use POSIX; for $n (1..5) { if(!fork){ POSIX::setsid(); open G,">up$n"; close G; while(1){ my $p=fork; if(defined $p && !$p){ select undef,undef,undef,0.05; exit } select undef,undef,undef,0.01; waitpid(-1,WNOHANG) } } } select undef,undef,undef,0.01 until 5 == (() = glob "up*"); open F,">pid"; print F "$$\n"; close F; sleep 60'"#;
        let mut child = job.start(script).await.expect("start");
        job.written("pid").await;
        let report = child.stop().await;
        assert!(
            matches!(report, StopReport::Confirmed { swept } if swept >= 5),
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn stop_catches_a_process_that_is_never_the_same_twice() {
        let job = Job::new();
        // Each process forks and exits at once, and counts itself in a file.
        // It gives up after ten seconds in case the stop does not work.
        let script = r#"perl -e 'use POSIX; $end=time+10; if(!fork){ POSIX::setsid(); open F,">>count"; while(time<$end){ exit 0 if fork; syswrite F,"."; } exit 0 } wait; sleep 60'"#;
        let mut child = job.start(script).await.expect("start");
        let size = || std::fs::metadata(job.dir.join("count")).map_or(0, |file| file.len());
        while size() < 200 {
            sleep(Duration::from_millis(5)).await;
        }
        let report = child.stop().await;
        let after = size();
        sleep(Duration::from_millis(200)).await;
        assert!(report.is_confirmed(), "{report:?}");
        assert_eq!(size(), after, "still running after {report:?}");
    }

    #[test]
    fn ids_are_counted_across_the_wrap() {
        let look = |newest| ProcessLook {
            living: Vec::new(),
            ended: BTreeSet::new(),
            newest,
        };
        assert_eq!(look(10).ids_until(&look(15)), 5);
        assert_eq!(look(HIGHEST_PID - 1).ids_until(&look(3)), 5);
        let next: Vec<u32> = look(HIGHEST_PID - 1).next_ids(5).collect();
        assert_eq!(next, [HIGHEST_PID, 2, 3]);
    }

    #[tokio::test]
    async fn an_agent_that_kills_the_helper_is_never_reported_as_stopped() {
        let job = Job::new();
        let script = format!(
            "{DETACH}; until [ -s pid ]; do sleep 0.01; done; keep=$(cat pid); p=$(($$ - 100)); while [ $p -lt $(($$ + 400)) ]; do [ $p = $$ ] || [ $p = $keep ] || kill -9 $p 2>/dev/null; p=$((p + 1)); done; echo done > tried; sleep 60"
        );
        let mut child = job.start(&script).await.expect("start");
        job.written("tried").await;
        assert!(!child.helper_answers().await);
        let pid = job.written("pid").await;
        assert!(!child.stop().await.is_confirmed());
        let _ = std::process::Command::new("/bin/kill")
            .args(["-9", &pid])
            .status();
    }

    #[tokio::test]
    async fn a_frozen_helper_cannot_block_or_fake_a_stop() {
        let job = Job::new();
        let script = format!(
            "{DETACH}; until [ -s pid ]; do sleep 0.01; done; keep=$(cat pid); p=$(($$ - 50)); while [ $p -lt $(($$ + 200)) ]; do [ $p = $$ ] || [ $p = $keep ] || kill -STOP $p 2>/dev/null; p=$((p + 1)); done; echo done > tried; sleep 60"
        );
        let mut child = job.start(&script).await.expect("start");
        job.written("tried").await;
        assert!(!child.helper_answers().await);
        let pid = job.written("pid").await;
        // The kernel wakes the helper when the agent's group ends. Either way
        // the report has to match what is running.
        let confirmed = child.stop().await.is_confirmed();
        let running = is_running(&pid).await;
        let _ = std::process::Command::new("/bin/kill")
            .args(["-9", &pid])
            .status();
        assert_eq!(confirmed, !running);
    }

    #[tokio::test]
    async fn two_jobs_cannot_reach_each_other() {
        let job = Job::new();
        // Same folder, so the two sandbox profiles are identical.
        let mut first = job.start("echo $$ > first; sleep 60").await.expect("first");
        let first_pid = job.written("first").await;
        let mut second = job
            .start(&format!(
                "if kill -0 {first_pid} 2>/dev/null; then echo reached; else echo refused; fi > second; sleep 60"
            ))
            .await
            .expect("second");
        assert_eq!(job.written("second").await, "refused");
        assert!(second.stop().await.is_confirmed());
        assert!(is_running(&first_pid).await);
        assert!(first.stop().await.is_confirmed());
        assert!(!is_running(&first_pid).await);
    }

    #[tokio::test]
    async fn the_pipes_have_no_name_once_the_agent_runs() {
        let job = Job::new();
        let mut child = job
            .start("ls -A > seen.tmp; mv seen.tmp seen; sleep 60")
            .await
            .expect("start");
        assert_eq!(job.written("seen").await, "seen.tmp");
        assert!(child.stop().await.is_confirmed());
    }

    #[tokio::test]
    async fn dropping_the_handle_ends_the_agent() {
        let job = Job::new();
        let child = job.start("echo $$ > pid; sleep 60").await.expect("start");
        let pid = job.written("pid").await;
        drop(child);
        for _ in 0..200 {
            if !is_running(&pid).await {
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
        panic!("the agent outlived its handle");
    }
}
