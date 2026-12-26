//! What one job may use, and what it has used so far.
//!
//! Every retry opens a new session, and so does a restart of the daemon. So the
//! count is per issue, in the owner's data folder, where the agent cannot reach
//! it.

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{
    sync::{watch, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
    time::sleep,
};
use x0x_symphony_core::{sha256_hex, IssueId};

use crate::{config::JobLimits, Error, Result};

/// How often the running time is written down.
const TICK: Duration = Duration::from_secs(15);
/// How long closed requests may take to be counted.
const SETTLING: Duration = Duration::from_secs(2);
/// Requests that may be open at the same time. Each can be large.
const MOST_REQUESTS: u32 = 8;

/// What a job has used, over all its sessions.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Used {
    /// Not read back. It tells the owner whose file this is.
    issue: String,
    pub(crate) running_ms: u64,
    pub(crate) model_calls: u64,
    pub(crate) tokens: u64,
    /// Answers for which the model server stated no number of tokens.
    pub(crate) uncounted_answers: u64,
    /// The job stopped for another reason than its limits, so its owner does
    /// not renew them by letting it go on. Never written if it also reached one:
    /// it could not go on then.
    #[serde(default)]
    waiting: bool,
}

/// Counts what a job uses and says when a limit is reached.
pub(crate) struct Meter {
    limits: JobLimits,
    file: PathBuf,
    state: Mutex<State>,
    /// Why the job has to stop, once it has to.
    pub(crate) reached: watch::Sender<Option<String>>,
    /// How many requests may be open. With a token limit only one, because what
    /// an answer costs is known only at its end.
    room: Arc<Semaphore>,
    places: u32,
}

struct State {
    used: Used,
    /// When the session began, while it lasts.
    since: Option<Instant>,
    /// The session has ended. What is counted later must not bring back a count
    /// that was reset in the meantime.
    over: bool,
}

/// A fresh allowance for a job that has stopped at its limit. Until it is
/// settled the old count is only set aside, so a crash cannot lose it.
#[must_use]
pub struct Renewal {
    file: PathBuf,
    /// Nothing, if the job goes on with what is left.
    aside: Option<PathBuf>,
}

impl Renewal {
    /// Let the job for `issue` use as much again, if it stopped at a limit.
    /// `None` when nothing has been counted for it on this machine.
    ///
    /// # Errors
    ///
    /// Returns an error when the count cannot be set aside.
    pub fn grant(data_dir: &Path, issue: &IssueId) -> std::io::Result<Option<Self>> {
        let file = file_for(&jobs_folder(data_dir), issue.as_str());
        let used = std::fs::read(&file).ok();
        let used = used.and_then(|text| serde_json::from_slice::<Used>(&text).ok());
        if used.is_some_and(|used| used.waiting) {
            return Ok(Some(Self { file, aside: None }));
        }
        let aside = file.with_extension("renewing");
        match std::fs::rename(&file, &aside) {
            // One that a crash interrupted.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !aside.exists() => {
                return Ok(None)
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        Ok(Some(Self {
            file,
            aside: Some(aside),
        }))
    }

    /// Settle it: the job goes on, or else its old count comes back.
    ///
    /// # Errors
    ///
    /// Returns an error when the files cannot be changed.
    pub fn settle(self, goes_on: bool) -> std::io::Result<()> {
        let Some(aside) = self.aside else {
            return Ok(());
        };
        if goes_on || self.file.exists() {
            std::fs::remove_file(aside)
        } else {
            std::fs::rename(aside, self.file)
        }
    }
}

/// Runs while a session is open.
pub(crate) struct Clock {
    meter: Arc<Meter>,
    ticker: AbortHandle,
}

impl Meter {
    /// Go on counting for `issue`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitReached`] when nothing is left, or when it is not
    /// known how much is left.
    pub(crate) fn open(folder: &Path, issue: &str, limits: JobLimits) -> Result<Arc<Self>> {
        let file = file_for(folder, issue);
        let mut used = match std::fs::read(&file) {
            Ok(text) => {
                serde_json::from_slice::<Used>(&text).map_err(|error| unknown(&file, &error))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Used {
                issue: issue.to_owned(),
                ..Used::default()
            }),
            Err(error) => Err(unknown(&file, &error)),
        }?;
        let was_waiting = std::mem::take(&mut used.waiting);
        if let Some(why) = limits.reached_by(&used) {
            if was_waiting {
                // The owner may have lowered a limit. Now it is what counts.
                write_used(&file, &used).map_err(Error::LimitReached)?;
            }
            return Err(Error::LimitReached(why));
        }
        let places = if limits.tokens.is_some() {
            1
        } else {
            MOST_REQUESTS
        };
        let meter = Self {
            limits,
            file,
            state: Mutex::new(State {
                used,
                since: None,
                over: false,
            }),
            reached: watch::channel(None).0,
            room: Arc::new(Semaphore::new(places as usize)),
            places,
        };
        Ok(Arc::new(meter))
    }

    /// Forget what `issue` has used, because its work was handed over.
    pub(crate) fn forget(folder: &Path, issue: &str) {
        match std::fs::remove_file(file_for(folder, issue)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(%error, "could not reset what a job has used");
            }
            _ => {}
        }
    }

    /// Start the clock. It stops when the result is dropped.
    pub(crate) fn start(self: &Arc<Self>) -> Clock {
        let mut state = self.state();
        state.since = Some(Instant::now());
        self.save(&state);
        drop(state);
        let meter = Arc::clone(self);
        let ticker = tokio::spawn(async move {
            let limit = meter.limits.running();
            loop {
                let left = limit.saturating_sub(meter.state().running());
                sleep(left.min(TICK)).await;
                let state = meter.state();
                meter.save(&state);
                if state.running() >= limit {
                    let why = meter.limits.reached_by(&state.current());
                    drop(state);
                    meter.stop_job(why.unwrap_or_default());
                    return;
                }
            }
        });
        Clock {
            meter: Arc::clone(self),
            ticker: ticker.abort_handle(),
        }
    }

    /// Count a request to the model before it is sent, so that failed ones
    /// count too. Keep the result until the answer has ended.
    ///
    /// # Errors
    ///
    /// Returns the reason when the job may not ask again.
    pub(crate) async fn ask(&self) -> std::result::Result<OwnedSemaphorePermit, String> {
        let permit = Arc::clone(&self.room)
            .acquire_owned()
            .await
            .map_err(|error| error.to_string())?;
        let mut state = self.state();
        if let Some(why) = self.limits.reached_by(&state.current()) {
            self.stop_job(why);
        }
        if self.reached.borrow().is_none() {
            state.used.model_calls += 1;
            self.save(&state); // Stops the job if it fails.
        }
        drop(state);
        let why = self.reached.borrow().clone();
        why.map_or(Ok(permit), Err)
    }

    /// Whether answers have to say what they cost.
    pub(crate) const fn needs_tokens(&self) -> bool {
        self.limits.tokens.is_some()
    }

    /// Count an answer that has ended, or that nobody listens to any more.
    pub(crate) fn answered(&self, tokens: Option<u64>) {
        let mut state = self.state();
        match tokens {
            Some(tokens) => state.used.tokens = state.used.tokens.saturating_add(tokens),
            None => state.used.uncounted_answers += 1,
        }
        self.save(&state);
        if tokens.is_none() && self.needs_tokens() {
            if let Some(why) = self.limits.reached_by(&state.current()) {
                self.stop_job(why);
            }
        }
    }

    /// Wait until every open request is counted. Call it when the gateway has
    /// closed, before the session ends.
    pub(crate) async fn settled(&self) {
        let all = self.room.acquire_many(self.places);
        if tokio::time::timeout(SETTLING, all).await.is_err() {
            tracing::warn!("a request to the model was not counted in time");
        }
    }

    pub(crate) fn used(&self) -> Used {
        self.state().current()
    }

    /// Stop the job until its owner lets it go on, though it has not reached a
    /// limit.
    pub(crate) fn wait(&self, why: String) {
        let mut state = self.state();
        if self.reached.borrow().is_none() {
            state.used.waiting = true;
            self.save(&state);
        }
        drop(state);
        self.stop_job(why);
    }

    fn stop_job(&self, why: String) {
        // The first reason is the one that counts.
        self.reached.send_if_modified(|reached| {
            let first = reached.is_none();
            if first {
                *reached = Some(why);
            }
            first
        });
    }

    fn save(&self, state: &State) {
        if state.over {
            return;
        }
        let mut used = state.current();
        if state.since.is_some() {
            // In advance, so that a crash cannot give time back.
            used.running_ms = used.running_ms.saturating_add(millis(TICK));
        }
        used.waiting &= self.limits.reached_by(&used).is_none();
        if let Err(why) = write_used(&self.file, &used) {
            self.stop_job(why);
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Clock {
    fn drop(&mut self) {
        self.ticker.abort();
        let mut state = self.meter.state();
        state.used = state.current();
        state.since = None;
        self.meter.save(&state);
        state.over = true;
    }
}

impl State {
    fn running(&self) -> Duration {
        Duration::from_millis(self.used.running_ms)
            + self.since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    fn current(&self) -> Used {
        Used {
            running_ms: millis(self.running()),
            ..self.used.clone()
        }
    }
}

impl JobLimits {
    const fn running(&self) -> Duration {
        Duration::from_secs(self.minutes as u64 * 60)
    }

    /// Which limit `used` has reached, in words for the owner.
    fn reached_by(&self, used: &Used) -> Option<String> {
        if used.running_ms >= millis(self.running()) {
            return Some(format!(
                "the job has run for its {} min (job.minutes)",
                self.minutes
            ));
        }
        if used.model_calls >= u64::from(self.model_calls) {
            let plural = if self.model_calls == 1 { "" } else { "s" };
            return Some(format!(
                "the job has used its {} model call{plural} (job.model_calls)",
                self.model_calls
            ));
        }
        let limit = self.tokens?;
        if used.uncounted_answers > 0 {
            return Some(format!(
                "an answer ended without saying how many tokens it used, so the limit of \
                 {limit} tokens (job.tokens) cannot be kept"
            ));
        }
        (used.tokens >= limit).then(|| {
            format!(
                "the job has used {} tokens, and its limit is {limit} (job.tokens)",
                used.tokens
            )
        })
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn jobs_folder(data_dir: &Path) -> PathBuf {
    data_dir.join("jobs")
}

/// Issue ids come from other people, so they do not become file names.
fn file_for(folder: &Path, issue: &str) -> PathBuf {
    folder.join(format!("{}.json", sha256_hex(issue.as_bytes())))
}

/// Other people may read this text, so it does not give the full path.
fn unknown(file: &Path, error: &dyn std::fmt::Display) -> Error {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    Error::LimitReached(format!(
        "cannot read what the job has used so far: {error}. To count from nothing, \
         delete jobs/{name} in the data folder"
    ))
}

/// What a file of ours holds, or the default as long as there is none.
pub(crate) fn load<T: serde::de::DeserializeOwned + Default>(file: &Path) -> Result<T> {
    match std::fs::read(file) {
        Ok(text) => serde_json::from_slice(&text).map_err(|error| {
            Error::config(
                file.display().to_string(),
                format!("cannot be read: {error}"),
            )
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(error) => Err(Error::io(file, error)),
    }
}

fn write_used(file: &Path, used: &Used) -> std::result::Result<(), String> {
    let written = serde_json::to_vec(used)
        .map_err(std::io::Error::from)
        .and_then(|text| write(file, &text));
    // Only the kind: other people may read this, and the text has a path.
    written.map_err(|error| format!("cannot write down what the job uses: {}", error.kind()))
}

/// Write a file that [`load`] reads.
pub(crate) fn save(file: &Path, what: &impl Serialize) -> Result<()> {
    serde_json::to_vec_pretty(what)
        .map_err(std::io::Error::from)
        .and_then(|text| write(file, &text))
        .map_err(|error| Error::io(file, error))
}

/// Replace a file, whole or not at all. Only its owner can read it.
pub(crate) fn write(file: &Path, text: &[u8]) -> std::io::Result<()> {
    let folder = file.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(folder)?;
    let mut new = tempfile::NamedTempFile::new_in(folder)?;
    new.write_all(text)?;
    new.persist(file)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const LIMITS: JobLimits = JobLimits {
        minutes: 1,
        model_calls: 2,
        tokens: None,
    };

    fn why(result: Result<Arc<Meter>>) -> String {
        match result {
            Err(Error::LimitReached(why)) => why,
            Err(error) => panic!("another error: {error}"),
            Ok(_) => panic!("it may go on"),
        }
    }

    #[tokio::test]
    async fn calls_are_counted_over_all_sessions_of_a_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = Meter::open(dir.path(), "a", LIMITS).expect("first");
        drop(first.ask().await.expect("call 1"));
        drop(first);
        let second = Meter::open(dir.path(), "a", LIMITS).expect("second");
        drop(second.ask().await.expect("call 2"));
        let refused = second.ask().await.expect_err("call 3");
        assert!(refused.contains("2 model calls"), "{refused}");
        assert_eq!(second.reached.borrow().as_deref(), Some(refused.as_str()));
        assert_eq!(second.used().model_calls, 2);
        assert_eq!(why(Meter::open(dir.path(), "a", LIMITS)), refused);

        // Another job has its own count, and more is allowed when the owner says so.
        assert!(Meter::open(dir.path(), "A", LIMITS).is_ok());
        let more = JobLimits {
            model_calls: 3,
            ..LIMITS
        };
        assert!(Meter::open(dir.path(), "a", more).is_ok());
        Meter::forget(dir.path(), "a");
        assert_eq!(
            Meter::open(dir.path(), "a", LIMITS)
                .expect("new")
                .used()
                .model_calls,
            0
        );
    }

    #[tokio::test]
    async fn the_owner_can_allow_as_much_again_and_take_it_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let issue = IssueId::new("a").expect("id");
        assert!(Renewal::grant(dir.path(), &issue).expect("read").is_none());
        let calls = || {
            Meter::open(&jobs_folder(dir.path()), "a", LIMITS)
                .expect("open")
                .used()
                .model_calls
        };
        let meter = Meter::open(&jobs_folder(dir.path()), "a", LIMITS).expect("open");
        drop(meter.ask().await.expect("call"));
        let renewal = Renewal::grant(dir.path(), &issue).expect("read");
        assert_eq!(calls(), 0);
        renewal.expect("counted").settle(false).expect("undo");
        assert_eq!(calls(), 1);
        // Not settled, because of a crash.
        let renewal = Renewal::grant(dir.path(), &issue).expect("read");
        assert!(renewal.is_some());
        let again = Renewal::grant(dir.path(), &issue).expect("read");
        again.expect("still counted").settle(true).expect("done");
        assert_eq!(calls(), 0);
        assert!(Renewal::grant(dir.path(), &issue).expect("read").is_none());
    }

    #[tokio::test]
    async fn a_job_that_waits_can_always_go_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let issue = IssueId::new("a").expect("id");
        let folder = jobs_folder(dir.path());
        let resume = || {
            let renewal = Renewal::grant(dir.path(), &issue).expect("read");
            renewal.expect("counted").settle(true).expect("settle");
        };
        let open = |limits| Meter::open(&folder, "a", limits);
        let meter = open(LIMITS).expect("open");
        drop(meter.ask().await.expect("call 1"));
        meter.wait("away".to_owned());
        resume();
        let meter = open(LIMITS).expect("open");
        assert_eq!(meter.used().model_calls, 1, "it goes on with what is left");
        // The last call that it may make is the one that nobody answers.
        drop(meter.ask().await.expect("call 2"));
        meter.wait("away".to_owned());
        assert_eq!(meter.reached.borrow().as_deref(), Some("away"));
        resume();
        let meter = open(LIMITS).expect("a limit was reached, so it is renewed");
        assert_eq!(meter.used().model_calls, 0);

        // Limits can also be reached, or lowered, after it began to wait.
        drop(meter.ask().await.expect("call"));
        meter.wait("away".to_owned());
        let lower = JobLimits {
            model_calls: 1,
            ..LIMITS
        };
        assert!(why(open(lower)).contains("1 model call "));
        resume();
        let tokens = JobLimits {
            tokens: Some(9),
            ..LIMITS
        };
        let meter = open(tokens).expect("renewed");
        let permit = meter.ask().await.expect("call");
        meter.wait("away".to_owned());
        meter.answered(None);
        drop(permit);
        resume();
        assert!(open(tokens).is_ok());
    }

    #[tokio::test]
    async fn a_crash_cannot_give_time_back() {
        let dir = tempfile::tempdir().expect("tempdir");
        let meter = Meter::open(dir.path(), "a", LIMITS).expect("open");
        let clock = meter.start();
        // What a new daemon would find if this one died now.
        let found = Meter::open(dir.path(), "a", LIMITS).expect("found");
        assert!(found.used().running_ms >= millis(TICK));
        drop(clock);
        let found = Meter::open(dir.path(), "a", LIMITS).expect("found");
        assert!(found.used().running_ms < millis(TICK));
    }

    #[tokio::test]
    async fn time_runs_out_by_itself() {
        let dir = tempfile::tempdir().expect("tempdir");
        let used = Used {
            running_ms: 59_950,
            ..Used::default()
        };
        let text = serde_json::to_vec(&used).expect("text");
        write(&file_for(dir.path(), "a"), &text).expect("write");
        let meter = Meter::open(dir.path(), "a", LIMITS).expect("open");
        let mut reached = meter.reached.subscribe();
        let _clock = meter.start();
        let text = tokio::time::timeout(TICK, reached.wait_for(Option::is_some))
            .await
            .expect("in time")
            .expect("open")
            .clone();
        assert!(text.expect("text").contains("its 1 min "));
        assert!(meter.ask().await.is_err());
    }

    #[tokio::test]
    async fn with_a_token_limit_every_answer_has_to_be_counted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let limits = JobLimits {
            model_calls: 10,
            tokens: Some(100),
            ..LIMITS
        };
        let meter = Meter::open(dir.path(), "a", limits).expect("open");
        let first = meter.ask().await.expect("call 1");
        let second = tokio::time::timeout(Duration::from_millis(50), meter.ask()).await;
        assert!(second.is_err(), "it has to wait for the first answer");
        meter.answered(Some(99));
        drop(first);
        drop(meter.ask().await.expect("1 token is left"));
        meter.answered(Some(1));
        assert!(why(Meter::open(dir.path(), "a", limits)).contains("100 tokens"));

        let meter = Meter::open(dir.path(), "b", limits).expect("open");
        meter.answered(None);
        let text = meter.ask().await.expect_err("unknown cost");
        assert!(text.contains("without saying"), "{text}");
        // Also after a restart.
        assert!(why(Meter::open(dir.path(), "b", limits)).contains("without saying"));
        let without = Meter::open(dir.path(), "c", LIMITS).expect("open");
        without.answered(None);
        assert!(without.ask().await.is_ok());
        assert_eq!(without.used().uncounted_answers, 1);
    }

    #[tokio::test]
    async fn a_request_still_open_at_the_end_is_counted_but_later_ones_are_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        let meter = Meter::open(dir.path(), "a", LIMITS).expect("open");
        let clock = meter.start();
        let permit = meter.ask().await.expect("call");
        let late = Arc::clone(&meter);
        tokio::spawn(async move {
            sleep(Duration::from_millis(50)).await;
            late.answered(Some(7));
            drop(permit);
        });
        meter.settled().await;
        drop(clock);
        let again = Meter::open(dir.path(), "a", LIMITS).expect("open");
        assert_eq!(again.used().tokens, 7);

        Meter::forget(dir.path(), "a");
        meter.answered(Some(7));
        assert_eq!(std::fs::read_dir(dir.path()).expect("list").count(), 0);
    }

    #[tokio::test]
    async fn a_count_that_cannot_be_kept_stops_the_job() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(file_for(dir.path(), "a"), "{").expect("write");
        let text = why(Meter::open(dir.path(), "a", LIMITS));
        assert!(text.contains("delete jobs/"), "{text}");
        assert!(!text.contains(&dir.path().display().to_string()), "{text}");

        let blocked = dir.path().join("file");
        std::fs::write(&blocked, "").expect("write");
        // Not found or not a folder, by system.
        if let Ok(meter) = Meter::open(&blocked, "b", LIMITS) {
            assert!(meter.ask().await.is_err());
        }
    }
}
