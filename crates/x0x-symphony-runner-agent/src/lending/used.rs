//! What a friend has used today, and what they may use.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use super::{now, service::ENDED, DAY};
use crate::{
    terms::{load, write},
    Result,
};

/// What a friend is told when nothing is left for today.
pub(crate) const USED_UP: &str = "today's share of the lent model is used up";

/// What a friend may use on one day. Days begin at midnight UTC.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DayLimits {
    /// Requests to the model.
    #[serde(default)]
    pub requests: Option<u64>,
    /// Tokens, as the model server states them. The last answer may go over it.
    #[serde(default)]
    pub tokens: Option<u64>,
}

/// What was used on one day.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Day {
    /// The date, in UTC.
    pub date: String,
    /// Requests that the model got.
    pub requests: u64,
    /// Tokens. An answer whose tokens are not known counts as a long one.
    pub tokens: u64,
}

pub(super) struct Used {
    file: PathBuf,
    limits: DayLimits,
    /// Nothing, once the loan is over.
    day: Mutex<Option<Day>>,
}

/// One request that is being answered. It is written down with a high count
/// first, so that neither a crash nor hanging up makes it free.
pub(super) struct Charge {
    used: Arc<Used>,
    date: String,
    reserved: u64,
    pub(super) tokens: Option<u64>,
}

/// Seconds until counting begins again.
pub(super) fn until_tomorrow() -> u64 {
    DAY - now() % DAY
}

impl DayLimits {
    /// Whether there is room for another request on `day`.
    pub(crate) fn allow(&self, day: &Day) -> bool {
        self.requests.is_none_or(|most| day.requests < most)
            && self.tokens.is_none_or(|most| day.tokens < most)
    }
}

impl Used {
    pub(super) fn open(file: PathBuf, limits: DayLimits) -> Result<Arc<Self>> {
        let day = Mutex::new(Some(load(&file)?));
        Ok(Arc::new(Self { file, limits, day }))
    }

    pub(super) fn today(&self) -> Day {
        self.lock()
            .as_mut()
            .map(Self::turn)
            .cloned()
            .unwrap_or_default()
    }

    /// Whether a request has a chance, before anything is done for it.
    pub(super) fn has_room(&self) -> bool {
        self.lock()
            .as_mut()
            .map(Self::turn)
            .is_some_and(|day| self.limits.allow(day))
    }

    /// Count a request that may use `tokens`.
    ///
    /// # Errors
    ///
    /// Returns what to tell the friend.
    pub(super) fn start(self: &Arc<Self>, tokens: u64) -> std::result::Result<Charge, String> {
        let mut day = self.lock();
        let day = day.as_mut().ok_or(ENDED)?;
        Self::turn(day);
        if !self.limits.allow(day) {
            return Err(USED_UP.to_owned());
        }
        let mut next = day.clone();
        next.requests += 1;
        next.tokens = next.tokens.saturating_add(tokens);
        self.save(&next)
            .map_err(|_error| "the lender's machine cannot count requests now")?;
        *day = next;
        Ok(Charge {
            used: Arc::clone(self),
            date: day.date.clone(),
            reserved: tokens,
            tokens: None,
        })
    }

    /// Drop the count, and its file, for good.
    pub(super) fn forget(&self) {
        let mut day = self.lock();
        *day = None;
        let _ = std::fs::remove_file(&self.file);
    }

    fn turn(day: &mut Day) -> &Day {
        let now = OffsetDateTime::now_utc();
        let today = now.date().to_string();
        // A clock that is set back a little must not give a day twice. A date
        // further ahead comes from a clock that was wrong.
        let tomorrow = (now + Duration::DAY).date().to_string();
        if day.date < today || day.date > tomorrow {
            *day = Day {
                date: today,
                ..Day::default()
            };
        }
        day
    }

    fn save(&self, day: &Day) -> std::io::Result<()> {
        serde_json::to_vec(day)
            .map_err(std::io::Error::from)
            .and_then(|text| write(&self.file, &text))
            .inspect_err(|error| tracing::warn!(%error, "cannot count what a friend uses"))
    }

    fn lock(&self) -> MutexGuard<'_, Option<Day>> {
        self.day.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let Some(tokens) = self.tokens else { return };
        let mut day = self.used.lock();
        let Some(day) = day.as_mut() else { return };
        if day.date == self.date {
            day.tokens = day
                .tokens
                .saturating_sub(self.reserved)
                .saturating_add(tokens);
            // If this fails, the higher count stays in the file.
            let _ = self.used.save(day);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_day_has_an_end_and_a_crash_is_not_free() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("used.json");
        let limits = DayLimits {
            requests: Some(3),
            tokens: Some(100),
        };
        let used = Used::open(file.clone(), limits).expect("used");
        let mut charge = used.start(90).expect("room");
        let again = || Used::open(file.clone(), limits).expect("used").today();
        assert_eq!((again().requests, again().tokens), (1, 90));
        charge.tokens = Some(10);
        drop(charge);
        assert_eq!((again().requests, again().tokens), (1, 10));
        drop(used.start(95).expect("room"));
        assert_eq!(used.today().tokens, 105, "not stated");
        assert!(used.start(1).is_err());

        for date in ["2000-01-01", "2999-01-01"] {
            let old = Day {
                date: date.to_owned(),
                requests: 9,
                tokens: 900,
            };
            used.save(&old).expect("save");
            let used = Used::open(file.clone(), limits).expect("used");
            for _ in 0..3 {
                used.start(1).expect("a new day").tokens = Some(0);
            }
            assert!(!used.has_room() && used.start(1).is_err(), "three");
        }
        let used = Used::open(file.clone(), DayLimits::default()).expect("used");
        let mut late = used.start(1).expect("room");
        used.forget();
        late.tokens = Some(1);
        drop(late);
        assert!(!file.exists() && used.start(1).is_err(), "over is over");
        std::fs::write(&file, "{").expect("write");
        assert!(Used::open(file, limits).is_err());
        assert!((1..=86_400).contains(&until_tomorrow()));
    }
}
