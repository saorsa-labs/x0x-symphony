//! Keeps the loans open.

use anyhow::Result;

use crate::place::Place;

/// There is no socket for the other commands on this system.
#[cfg(not(unix))]
#[allow(clippy::unused_async)]
pub(crate) async fn run(_place: &Place) -> Result<()> {
    anyhow::bail!("lending does not work on this system yet")
}

#[cfg(unix)]
pub(crate) use unix::run;

#[cfg(unix)]
mod unix {
    use std::{path::Path, sync::Arc, time::Duration};

    use anyhow::Context;
    use serde::{Deserialize, Serialize};
    use serde_json::{json, Value};
    use tokio::{
        io::AsyncWriteExt,
        net::{UnixListener, UnixStream},
        signal::unix::{signal, SignalKind},
    };
    use x0x_symphony_runner_agent::{
        files::{load, save},
        lending::{Lending, HOME_PORT},
    };

    use super::{Place, Result};
    use crate::{
        control::{read, Ask, SOCKET},
        place::run as run_program,
    };

    const LOOK_EVERY: Duration = Duration::from_secs(30);
    /// Connections that nobody finishes must not stay.
    const READ_LIMIT: Duration = Duration::from_secs(10);
    const SETTINGS: &str = "settings.json";

    #[derive(Clone, Copy, Default, Deserialize, Serialize)]
    struct Settings {
        #[serde(default)]
        lends_on_battery: bool,
        /// The owner's other machines may use the models here.
        #[serde(default)]
        home: bool,
    }

    struct Keeper {
        lending: Lending,
        file: std::path::PathBuf,
        settings: std::sync::Mutex<Settings>,
        /// Why the door for the owner's other machines is not open. Held while
        /// it is opened or closed, so that `look` does not undo it.
        home: tokio::sync::Mutex<Option<String>>,
    }

    /// Run until somebody stops it, or until it should start again: when x0xd has
    /// another address or token, or this program was replaced by a newer one.
    pub(crate) async fn run(place: &Place) -> Result<()> {
        let x0xd = place.x0xd()?;
        let lending = Lending::new(&place.data, &x0xd.url, Some(x0xd.token.clone()))?;
        let file = place.data.join(SETTINGS);
        let settings = std::sync::Mutex::new(load(&file)?);
        let keeper = Arc::new(Keeper {
            lending,
            file,
            settings,
            home: tokio::sync::Mutex::default(),
        });
        // Nobody else can be there: `Lending` holds the folder.
        let socket = place.data.join(SOCKET);
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket)
            .with_context(|| format!("cannot listen on {}", socket.display()))?;
        let me = std::env::current_exe().ok();
        let was = me.as_deref().and_then(stamp);
        let (mut term, mut int) = (
            signal(SignalKind::terminate())?,
            signal(SignalKind::interrupt())?,
        );
        let mut look = tokio::time::interval(LOOK_EVERY);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = int.recv() => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        tokio::spawn(answer(Arc::clone(&keeper), stream));
                    }
                }
                _ = look.tick() => {
                    let replaced = me.as_deref().and_then(stamp) != was;
                    // While x0xd is away its files can be gone, and that is no reason.
                    let moved = place.x0xd().is_ok_and(|now| now != x0xd);
                    if replaced || moved {
                        break;
                    }
                    keeper.look().await;
                }
            }
        }
        let _ = std::fs::remove_file(&socket);
        keeper.lending.close().await;
        Ok(())
    }

    /// Changes when another file takes the place of this one.
    fn stamp(file: &Path) -> Option<(u64, u64, i64)> {
        use std::os::unix::fs::MetadataExt;
        let about = std::fs::metadata(file).ok()?;
        Some((about.ino(), about.size(), about.mtime()))
    }

    async fn answer(keeper: Arc<Keeper>, mut stream: UnixStream) {
        let Ok(Ok(ask)) = tokio::time::timeout(READ_LIMIT, read(&mut stream)).await else {
            return;
        };
        let answer = match keeper.do_it(ask).await {
            Ok(answer) => json!({"ok": answer}),
            Err(error) => json!({"error": format!("{error:#}")}),
        };
        let _ = stream.write_all(answer.to_string().as_bytes()).await;
    }

    impl Keeper {
        fn settings(&self) -> std::sync::MutexGuard<'_, Settings> {
            self.settings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }

        async fn look(&self) {
            self.look_at_power().await;
            self.lending.look().await;
            let mut why = self.home.lock().await;
            if self.settings().home {
                let opened = self.lending.open_home(HOME_PORT).await;
                *why = opened.err().map(|error| error.to_string());
            }
        }

        fn set(&self, change: impl FnOnce(&mut Settings)) -> Result<()> {
            let mut settings = self.settings();
            let mut next = *settings;
            change(&mut next);
            save(&self.file, &next)?;
            *settings = next;
            Ok(())
        }

        /// Open or close the door for the owner's other machines, and say how it is.
        async fn home(&self, turn: Option<bool>) -> Result<Value> {
            let mut why = self.home.lock().await;
            match turn {
                Some(true) => {
                    self.lending.open_home(HOME_PORT).await?;
                    if let Err(error) = self.set(|settings| settings.home = true) {
                        // What it does not manage, `look` does.
                        let _ = self.lending.close_home().await;
                        return Err(error);
                    }
                    *why = None;
                }
                Some(false) => {
                    let saved = self.set(|settings| settings.home = false);
                    *why = None;
                    self.lending.close_home().await?;
                    saved?;
                }
                None => {}
            }
            Ok(json!({
                "on": self.settings().home,
                "open": self.lending.home_is_open(),
                "port": HOME_PORT,
                "problem": *why,
            }))
        }

        async fn look_at_power(&self) {
            let allowed = self.settings().lends_on_battery;
            self.lending.on_battery(!allowed && runs_on_battery().await);
        }

        async fn do_it(&self, ask: Ask) -> Result<Value> {
            match ask {
                Ask::Lend(wish) => {
                    let lent = self.lending.lend(wish).await?;
                    return Ok(json!(lent));
                }
                Ask::Unlend(id) => return Ok(json!({"ended": self.lending.end(&id).await?})),
                Ask::Pause(paused) => self.lending.pause(paused).await?,
                Ask::Home(turn) => return self.home(turn).await,
                Ask::Battery(allowed) => {
                    self.set(|settings| settings.lends_on_battery = allowed)?;
                    self.look_at_power().await;
                }
                Ask::Loans => {}
            }
            let battery = self.settings().lends_on_battery;
            Ok(json!({
                "loans": self.lending.loans().await,
                "paused": self.lending.is_paused(),
                "battery": battery,
            }))
        }
    }

    /// Whether this computer is not plugged in. One without a battery is.
    async fn runs_on_battery() -> bool {
        if cfg!(target_os = "macos") {
            let said = run_program(Path::new("/usr/bin/pmset"), &["-g", "batt"]).await;
            return said.is_ok_and(|said| is_battery(&said));
        }
        mains_are_off(Path::new("/sys/class/power_supply"))
    }

    /// `pmset` names the source in its first line.
    fn is_battery(said: &str) -> bool {
        said.lines()
            .next()
            .is_some_and(|line| line.contains("'Battery Power'"))
    }

    /// Linux has a folder for each battery and each plug.
    fn mains_are_off(supplies: &Path) -> bool {
        let read = |file: std::path::PathBuf| std::fs::read_to_string(file).unwrap_or_default();
        let supplies = std::fs::read_dir(supplies).into_iter().flatten().flatten();
        let plugs: Vec<bool> = supplies
            .map(|supply| supply.path())
            .filter(|supply| read(supply.join("type")).trim() == "Mains")
            .map(|plug| read(plug.join("online")).trim() == "1")
            .collect();
        !plugs.is_empty() && !plugs.contains(&true)
    }

    #[cfg(test)]
    #[allow(clippy::expect_used)]
    mod tests {
        use super::*;

        #[test]
        fn the_power_source_is_understood() {
            assert!(is_battery(
                "Now drawing from 'Battery Power'\n -InternalBattery-0 80%"
            ));
            assert!(!is_battery("Now drawing from 'AC Power'\n"));
            assert!(!is_battery(""));
            let dir = tempfile::tempdir().expect("tempdir");
            assert!(!mains_are_off(dir.path()));
            let plug = dir.path().join("AC");
            std::fs::create_dir(&plug).expect("folder");
            std::fs::write(plug.join("type"), "Mains\n").expect("type");
            std::fs::write(plug.join("online"), "0\n").expect("online");
            assert!(mains_are_off(dir.path()));
            std::fs::write(plug.join("online"), "1\n").expect("online");
            assert!(!mains_are_off(dir.path()));
        }
    }
}
