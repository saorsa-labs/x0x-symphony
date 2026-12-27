//! An agent that only talks: it answers with a borrowed model, and has no tools.

use std::{
    fs::{File, TryLockError},
    io::Read,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use x0x_symphony_runner_agent::{
    files::{load, save},
    reach::{NoAnswer, Role, Said},
};

use crate::{agent, Place};

/// x0x stops an agent after ten minutes, and then nobody learns why.
const LIMIT: Duration = Duration::from_mins(8);
const LONGEST_MESSAGE: u64 = 256 * 1024;
/// What is kept of a talk, in messages and in bytes.
const MOST_KEPT: usize = 60;
const LARGEST_KEPT: usize = 96 * 1024;
/// What x0x writes between its own words and the message.
const MESSAGE: &str = "\n\nMessage:\n";

/// The agent's answer to the message on standard input. When there is none, it
/// says why, because whoever asked sees nothing else.
pub(crate) async fn answer(place: &Place, name: &str) -> Result<String> {
    let until = Instant::now() + LIMIT;
    let mut prompt = Vec::new();
    std::io::stdin()
        .lock()
        .take(LONGEST_MESSAGE + 1)
        .read_to_end(&mut prompt)
        .context("the message cannot be read")?;
    if prompt.len() as u64 > LONGEST_MESSAGE {
        return Ok("I cannot answer: this message is too long.".to_owned());
    }
    let prompt = String::from_utf8_lossy(&prompt);
    let made = agent::read(place, name)?;
    // One message after the other, or they would lose each other's words.
    let lock = File::create(agent::folder(place).join(format!("{name}.lock")))?;
    while let Err(busy) = lock.try_lock() {
        match busy {
            TryLockError::Error(error) => return Err(error.into()),
            TryLockError::WouldBlock if Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            TryLockError::WouldBlock => {
                return Ok("I cannot answer now: I am busy with another message.".to_owned())
            }
        }
    }
    let file = agent::folder(place).join(format!("{name}.talk"));
    // Without its memory it can still answer.
    let mut talk: Vec<Said> = load(&file).unwrap_or_default();
    let (rules, message) = split(&prompt);
    // Others can borrow again as soon as this is said.
    let reach = crate::borrowing(place).await?.reach(&made.loan).await;
    let reach = match reach {
        Ok(reach) => reach,
        Err(why) => return Ok(format!("I cannot answer now: {why}.")),
    };
    let system = said(
        Role::System,
        format!(
            "{rules}\n\nYou have no tools: you cannot open files, run commands or look things up. \
             Say so when you are asked to."
        ),
    );
    let asked = said(Role::User, message.to_owned());
    loop {
        let mut all = vec![system.clone()];
        all.extend(talk.iter().cloned());
        all.push(asked.clone());
        let left = until.saturating_duration_since(Instant::now());
        match reach.answer(&all, left).await {
            Ok(text) => {
                talk.push(asked);
                talk.push(said(Role::Assistant, text.clone()));
                shorten(&mut talk, MOST_KEPT, LARGEST_KEPT);
                save(&file, &talk)?;
                return Ok(text);
            }
            // Forget the older half, and try again.
            Err(NoAnswer::TooLong) if !talk.is_empty() => {
                let half = talk.len() / 2;
                shorten(&mut talk, half, LARGEST_KEPT);
            }
            Err(NoAnswer::TooLong) => {
                return Ok(format!(
                    "I cannot answer: this message is too long for {}.",
                    reach.model()
                ))
            }
            // Perhaps the model itself said it, and then no message would ever
            // be sent again.
            Err(NoAnswer::Secret(_)) if !talk.is_empty() => talk.clear(),
            Err(NoAnswer::Secret(what)) => {
                return Ok(format!(
                    "I did not send this on. It has what looks like {what} in it, and {} runs on \
                     somebody else's computer.",
                    reach.model()
                ))
            }
            Err(NoAnswer::Because(why)) => return Ok(format!("I cannot answer now: {why}.")),
        }
    }
}

fn said(role: Role, content: String) -> Said {
    Said { role, content }
}

/// x0x's own words, and the message.
fn split(prompt: &str) -> (&str, &str) {
    prompt.split_once(MESSAGE).unwrap_or(("", prompt))
}

/// Keep the newest, and begin with a question.
fn shorten(said: &mut Vec<Said>, most: usize, largest: usize) {
    let size = |said: &[Said]| said.iter().map(|one| one.content.len()).sum::<usize>();
    while said.len() > most || size(said) > largest {
        said.remove(0);
    }
    while said.first().is_some_and(|first| first.role != Role::User) {
        said.remove(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_told_from_the_words_around_it() {
        let prompt = "You are wren.\n\nMessage:\nhello\n\nMessage:\nagain";
        assert_eq!(split(prompt), ("You are wren.", "hello\n\nMessage:\nagain"));
        assert_eq!(split("hello"), ("", "hello"));
    }

    #[test]
    fn a_long_talk_keeps_its_end() {
        let turn = |n: usize| {
            let role = if n.is_multiple_of(2) {
                Role::User
            } else {
                Role::Assistant
            };
            said(role, format!("{n:04}"))
        };
        let mut talk: Vec<Said> = (0..10).map(turn).collect();
        shorten(&mut talk, 5, 1000);
        assert_eq!(talk.first().map(|one| one.content.as_str()), Some("0006"));
        shorten(&mut talk, 5, 8);
        assert_eq!(talk.len(), 2);
        shorten(&mut talk, 0, 8);
        assert!(talk.is_empty());
    }
}
