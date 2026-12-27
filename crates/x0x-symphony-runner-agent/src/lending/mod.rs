//! Lends a model on this machine to a friend over x0x.
//!
//! Each loan has a port of its own on this machine. An owner-signed x0x grant
//! lets one friend reach that port and nothing else. Behind it is a small
//! service that passes on plain requests to one model.
//!
//! What a loan needs from x0xd is put in place, and taken away, step by step,
//! and any step can fail. So the loans are in a file, and [`Lending::keep`]
//! compares it with x0xd again and again.
//!
//! The owner's other machines have a port of their own, for all models here. It
//! is closed unless the owner opens it.

mod answer;
mod ask;
mod home;
mod service;
mod turns;
mod used;

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, PoisonError,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use tokio::{net::TcpListener, sync::Mutex};

pub(crate) use self::{
    service::{client, ENDED, RESTS},
    used::USED_UP,
};
pub use used::{Day, DayLimits};

use self::{
    service::{hold, Lent, Model, Rest, PAUSED},
    turns::Turns,
    used::Used,
};
use crate::{
    acp::short,
    borrowing::offer_id,
    config::{check_model_url, expand, is_loopback},
    credential::SignIn,
    discover::{local_model_servers, read_models},
    door::Door,
    files::{load, save},
    x0xd::{is_agent_id, LetsIn, X0xd},
    AgentsConfig, Error, Result,
};

/// Where the owner's other machines find the models of this one.
pub const HOME_PORT: u16 = 28_000;
/// Where loans are. Systems do not hand these out to programs that want any
/// free port. No loan may be on [`HOME_PORT`]: its friend could use everything.
pub(crate) const PORTS: std::ops::Range<u16> = HOME_PORT + 1..29_000;
/// x0x allows no longer grant.
const MOST_DAYS: u32 = 90;
const LOOK_EVERY: Duration = Duration::from_secs(30);
const DAY: u64 = 86_400;
/// Stands where the id of a loan does, and looks like none.
const HOME: &str = "home";

/// A loan that the owner wants to give.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NewLoan {
    /// The model, as its server calls it.
    pub model: String,
    /// The friend's x0x agent id, or their name in the contacts.
    pub to: String,
    /// Base URL of the model server. Without it, the known local servers are
    /// asked for the model.
    #[serde(default)]
    pub server: Option<String>,
    /// A file with the key that the model server wants, if any.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// How long the loan lasts.
    pub days: u32,
    /// What the friend may use on one day.
    #[serde(default)]
    pub limits: DayLimits,
}

/// A loan, as its owner sees it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LoanView {
    /// Its name on this machine.
    pub id: String,
    /// What the friend's machine calls the offer, once x0xd has made the grant.
    pub offer: Option<String>,
    /// What the friend calls the model.
    pub model: String,
    /// The friend, as the owner named them.
    pub to: String,
    /// The friend's x0x agent id.
    pub agent: String,
    /// When it ends, in seconds since 1970.
    pub ends: u64,
    /// What the friend may use on one day.
    pub limits: DayLimits,
    /// What they used today.
    pub today: Day,
    /// Whether the friend can use it now.
    pub open: bool,
    /// Why not, or why it is about to go.
    pub problem: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Loan {
    /// What the server calls the model, and what the friend does.
    model: String,
    name: String,
    server: String,
    key_file: Option<PathBuf>,
    to: String,
    agent: String,
    port: u16,
    ends: u64,
    limits: DayLimits,
    /// The grant's id. It is also the friend's key, so it is never shown.
    grant: Option<String>,
    /// Why it is being taken back, once it is.
    ending: Option<String>,
}

/// What is in `loans.json`.
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    /// Marks our lines in x0xd's list, which other programs use too.
    mark: String,
    /// The x0x agent that lends. Another one knows nothing of these loans.
    agent: String,
    loans: BTreeMap<String, Loan>,
    /// The owner wants no requests answered for now.
    #[serde(default)]
    paused: bool,
}

/// What came of taking a loan back. The friend is cut off in any case.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Ended {
    /// x0xd has forgotten the loan too.
    Everywhere,
    /// x0xd has yet to be told, which is tried until it works.
    HereFirst,
    /// x0xd runs with another agent. The one that gave the loan still lets the
    /// friend through to a port where nothing listens.
    OnlyHere,
}

/// The open ports. They have a lock of their own, because closing one must not
/// wait for x0xd.
#[derive(Default)]
struct Doors {
    /// Set when the daemon stops.
    closed: bool,
    /// `None` is a loan that was taken back, and must not open again.
    open: BTreeMap<String, Option<Door>>,
    /// For the owner's other machines.
    home: Option<Door>,
}

struct State {
    saved: Saved,
    used: BTreeMap<String, Arc<Used>>,
    /// Loans whose grant x0xd is making. That can take long.
    making: BTreeSet<String>,
    problems: BTreeMap<String, String>,
    /// Why x0xd could not be asked last time.
    trouble: Option<String>,
}

/// The loans of this machine.
pub struct Lending {
    folder: PathBuf,
    data_dir: PathBuf,
    x0xd: X0xd,
    /// How our lines in x0xd's list begin.
    mark: String,
    turns: Arc<Turns>,
    rest: Arc<Rest>,
    doors: std::sync::Mutex<Doors>,
    /// x0xd may have a line for a door that is closed.
    untidy: AtomicBool,
    state: Mutex<State>,
    /// Held as long as we run. Two daemons would undo each other's loans.
    _only_one: std::fs::File,
}

/// Seconds since 1970.
pub(crate) fn now() -> u64 {
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)
}

fn new_id() -> String {
    format!("{:08x}", rand::random::<u32>())
}

impl Lending {
    /// Read the loans in `data_dir`. Nothing is open until [`Self::keep`] runs.
    ///
    /// # Errors
    ///
    /// Returns an error when the file with the loans cannot be used, or another
    /// daemon uses it.
    pub fn new(data_dir: &Path, x0xd_url: &str, x0xd_token: Option<String>) -> Result<Self> {
        let folder = data_dir.join("lending");
        let only_one = hold_folder(&folder, "lock")?;
        let mut saved: Saved = load(&folder.join("loans.json"))?;
        // The last one of us may not have been able to tidy up.
        let untidy = AtomicBool::new(!saved.mark.is_empty());
        if saved.mark.is_empty() {
            saved.mark = new_id();
        }
        let used = saved.loans.iter().filter_map(|(id, loan)| {
            // A count that cannot be read is told when the loan opens.
            let used = Used::open(used_file(&folder, id), loan.limits).ok()?;
            Some((id.clone(), used))
        });
        let used = used.collect();
        let rest = Arc::new(Rest::default());
        rest.paused.store(saved.paused, Ordering::Relaxed);
        Ok(Self {
            folder,
            mark: format!("x0x-symphony loan {}/", saved.mark),
            data_dir: data_dir.to_path_buf(),
            x0xd: X0xd::new(x0xd_url, x0xd_token)?,
            turns: Arc::default(),
            rest,
            doors: std::sync::Mutex::default(),
            untidy,
            state: Mutex::new(State {
                saved,
                used,
                making: BTreeSet::new(),
                problems: BTreeMap::new(),
                trouble: None,
            }),
            _only_one: only_one,
        })
    }

    /// Open the loans, and keep them and x0xd in step for as long as this runs.
    pub async fn keep(&self) {
        loop {
            self.look().await;
            tokio::time::sleep(LOOK_EVERY).await;
        }
    }

    /// Compare the loans with x0xd once, and put right what differs.
    pub async fn look(&self) {
        let mut state = self.state.lock().await;
        let (closed, home) = {
            let doors = self.doors();
            (doors.closed, doors.home.as_ref().map(Door::port))
        };
        let untidy = self.untidy.load(Ordering::Relaxed);
        if closed || (state.saved.loans.is_empty() && home.is_none() && !untidy) {
            return;
        }
        if let Some(port) = home {
            if let Err(error @ Error::FriendComesIn(_)) = self.check_no_friend(port).await {
                tracing::warn!(%error, "the owner's other machines are cut off");
                self.shut_home().await;
            }
        }
        let looked = if state.saved.loans.is_empty() {
            self.put_entries_right().await
        } else {
            self.put_right(&mut state).await
        };
        if let Err(error) = &looked {
            tracing::warn!(%error, "cannot look after the loans now");
        }
        state.trouble = looked.err().map(|error| error.to_string());
    }

    /// Lend a model. Returns once the friend can use it.
    ///
    /// # Errors
    ///
    /// Returns an error, with nothing lent, when a term is not possible, the
    /// model is not there, or x0x is not ready.
    pub async fn lend(&self, wish: NewLoan) -> Result<LoanView> {
        let to = short(wish.to.trim());
        if !(1..=MOST_DAYS).contains(&wish.days) {
            let why = format!("must be between 1 and {MOST_DAYS}");
            return Err(Error::config("days", why));
        }
        if wish.limits.requests == Some(0) || wish.limits.tokens == Some(0) {
            return Err(Error::config("limits", "must be more than nothing"));
        }
        let server = self.find_server(&wish).await?;
        let me = self.x0xd.check_ready().await?;
        let agent = if is_agent_id(&to) {
            to.to_ascii_lowercase()
        } else {
            self.x0xd.find_contact(&to).await?
        };
        let mut state = self.state.lock().await;
        if state.saved.loans.is_empty() {
            state.saved.agent.clone_from(&me);
        }
        Self::check_agent(&state.saved, &me)?;
        let (port, held) = free_port(&state.saved).await?;
        let id = new_id();
        let mut loan = Loan {
            name: name_for_friend(&wish.model),
            model: wish.model,
            server,
            key_file: wish.key_file,
            to,
            agent,
            port,
            ends: now() + u64::from(wish.days) * DAY,
            limits: wish.limits,
            grant: None,
            ending: None,
        };
        // Written down first, so that a crash leaves nothing behind in x0xd.
        state.saved.loans.insert(id.clone(), loan.clone());
        state.making.insert(id.clone());
        let mut made = self.save(&state.saved);
        if made.is_ok() {
            drop(state);
            let grant = self.x0xd.grant(&me, &loan.agent, port, loan.ends).await;
            state = self.state.lock().await;
            made = grant.map(|grant| loan.grant = Some(grant));
        }
        state.making.remove(&id);
        if let Some(saved) = state.saved.loans.get_mut(&id) {
            saved.grant.clone_from(&loan.grant);
        }
        if made.is_ok() {
            made = async {
                self.save(&state.saved)?;
                self.open(&mut state, &id, &loan, held)?;
                self.x0xd
                    .add_entry(LetsIn::Grant, port, &self.note(&id))
                    .await
            }
            .await;
        }
        if let Err(error) = made {
            self.take_back(&mut state, &id, "it could not be set up")
                .await;
            return Err(error);
        }
        Ok(self.view(&state, &id, &loan))
    }

    /// Let the owner's other machines use the models here, at `port`. The terms of
    /// loans do not count for them, and they go before friends.
    ///
    /// # Errors
    ///
    /// Returns an error, with nothing opened, when x0x is not ready or somebody
    /// else could come in.
    pub async fn open_home(&self, port: u16) -> Result<()> {
        // Held to the end, so that it is not closed halfway.
        let state = self.state.lock().await;
        if self.home_is_open() {
            return Ok(());
        }
        self.x0xd.check_ready().await?;
        self.check_no_friend(port).await?;
        let held = hold(port)
            .await
            .map_err(|_| Error::X0x(format!("another program uses port {port}")))?;
        // Our mark has to be the same after the next start.
        self.save(&state.saved)?;
        let door = home::open(held, self.data_dir.clone(), Arc::clone(&self.turns))?;
        {
            let mut doors = self.doors();
            if doors.closed {
                return Err(Error::X0x("the daemon is stopping".to_owned()));
            }
            doors.home = Some(door);
        }
        let told = self.put_entries_right().await;
        if told.is_err() {
            self.shut_home().await;
        }
        told
    }

    /// Cut the owner's other machines off.
    ///
    /// # Errors
    ///
    /// Returns an error when x0xd was not told. They are cut off all the same.
    pub async fn close_home(&self) -> Result<()> {
        self.shut_home().await;
        let _state = self.state.lock().await;
        // It may have been about to open.
        self.shut_home().await;
        self.put_entries_right().await
    }

    /// There is no key at that door, so x0x must let no friend come to it.
    async fn check_no_friend(&self, port: u16) -> Result<()> {
        let grants = self.x0xd.grants().await?;
        let mut active = grants.iter().filter(|grant| grant.active);
        if active.any(|grant| grant.ports.contains(&u64::from(port))) {
            return Err(Error::FriendComesIn(port));
        }
        Ok(())
    }

    async fn shut_home(&self) {
        let door = self.doors().home.take();
        if let Some(door) = door {
            door.close().await;
        }
    }

    /// Whether the owner's other machines can use the models here.
    #[must_use]
    pub fn home_is_open(&self) -> bool {
        self.doors().home.is_some()
    }

    /// Answer nothing new, or go on. The loans stay, and friends are told why.
    ///
    /// # Errors
    ///
    /// Returns an error when it cannot be written down. It is done all the same.
    pub async fn pause(&self, paused: bool) -> Result<()> {
        self.rest.paused.store(paused, Ordering::Relaxed);
        let mut state = self.state.lock().await;
        state.saved.paused = paused;
        self.save(&state.saved)
    }

    /// Whether the owner paused all loans.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.rest.paused.load(Ordering::Relaxed)
    }

    /// Answer nothing new while the machine runs on its battery. Whoever runs
    /// this has to notice.
    pub fn on_battery(&self, is: bool) {
        self.rest.on_battery.store(is, Ordering::Relaxed);
    }

    /// The loans, those being taken back too.
    pub async fn loans(&self) -> Vec<LoanView> {
        let state = self.state.lock().await;
        let loans = state.saved.loans.iter();
        loans
            .map(|(id, loan)| self.view(&state, id, loan))
            .collect()
    }

    /// Take a loan back. The friend is cut off before this returns.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no such loan.
    pub async fn end(&self, id: &str) -> Result<Ended> {
        let door = self.doors().open.insert(id.to_owned(), None).flatten();
        if let Some(door) = door {
            door.close().await;
        }
        let mut state = self.state.lock().await;
        if !state.saved.loans.contains_key(id) {
            // Our mark is gone if somebody ended it while we waited.
            return match self.doors().open.remove(id) {
                Some(_) => Err(Error::UnknownLoan(short(id))),
                None => Ok(Ended::Everywhere),
            };
        }
        let agent = self.x0xd.agent().await;
        if agent.is_ok_and(|agent| agent != state.saved.agent) {
            self.drop_loan(&mut state, id)?;
            return Ok(Ended::OnlyHere);
        }
        let told = self.take_back(&mut state, id, "the owner took it back");
        Ok(if told.await {
            Ended::Everywhere
        } else {
            Ended::HereFirst
        })
    }

    /// Close every loan, and the door for the owner's machines, until the next start. While nothing of ours listens, no
    /// other program must be reachable on its port.
    pub async fn close(&self) {
        let open: Vec<_> = {
            let mut doors = self.doors();
            doors.closed = true;
            let loans = std::mem::take(&mut doors.open);
            loans
                .into_values()
                .flatten()
                .chain(doors.home.take())
                .collect()
        };
        if open.is_empty() {
            return;
        }
        for door in open {
            door.close().await;
        }
        // Nothing is open, so this takes away every line of ours.
        if let Err(error) = self.put_entries_right().await {
            tracing::warn!(%error, "x0xd was not told that the loans are closed");
        }
    }

    fn doors(&self) -> std::sync::MutexGuard<'_, Doors> {
        self.doors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The daemon can be started with another x0xd, or x0xd can get another
    /// identity. Neither says anything about our loans.
    fn check_agent(saved: &Saved, me: &str) -> Result<()> {
        if saved.agent == me {
            return Ok(());
        }
        Err(Error::X0x(format!(
            "the loans here belong to another x0x agent, {}. Use x0xd with that one or, if \
             it is gone for good, take them back",
            saved.agent
        )))
    }

    async fn find_server(&self, wish: &NewLoan) -> Result<String> {
        let model = &wish.model;
        if in_a_cloud(model) {
            return Err(Error::config(
                "model",
                "this model runs in a provider's cloud, on your account. Only models on this \
                 machine can be lent",
            ));
        }
        let Some(server) = &wish.server else {
            if wish.key_file.is_some() {
                return Err(Error::config("key_file", "needs the server it is for"));
            }
            return self.find_local_server(model).await;
        };
        let server = server.trim_end_matches('/');
        if !reqwest::Url::parse(server).is_ok_and(|url| is_loopback(&url)) {
            let why = "only a model server on this machine can be lent, by its address, such as \
                       http://127.0.0.1:11434/v1";
            return Err(Error::config("server", why));
        }
        check_model_url(server).map_err(|why| Error::config("server", why))?;
        let mut request = client()?
            .get(format!("{server}/models"))
            .timeout(Duration::from_secs(10));
        if let Some(key) = sign_in(wish.key_file.as_deref()).read().await? {
            request = request.bearer_auth(key.reveal());
        }
        let models = read_models(request).await.ok_or_else(|| {
            Error::config("server", format!("{server} gives no list of its models"))
        })?;
        if models.contains(model) {
            return Ok(server.to_owned());
        }
        Err(no_model(model, &models))
    }

    async fn find_local_server(&self, model: &str) -> Result<String> {
        let config = AgentsConfig::load(&self.data_dir)?;
        let mut offered = Vec::new();
        for server in local_model_servers(&config).await {
            if server.models.iter().any(|name| name == model) {
                return Ok(server.url);
            }
            offered.extend(server.models);
        }
        Err(no_model(model, &offered))
    }

    fn open(&self, state: &mut State, id: &str, loan: &Loan, held: TcpListener) -> Result<()> {
        let key = loan
            .grant
            .clone()
            .ok_or_else(|| Error::X0x("x0xd has not made the grant for this loan".to_owned()))?;
        let used = if let Some(used) = state.used.get(id) {
            Arc::clone(used)
        } else {
            let used = Used::open(used_file(&self.folder, id), loan.limits)?;
            state.used.insert(id.to_owned(), Arc::clone(&used));
            used
        };
        let lent = Lent {
            key,
            model: Model {
                name: loan.name.clone(),
                id: loan.model.clone(),
                server: loan.server.clone(),
                sign_in: sign_in(loan.key_file.as_deref()),
            },
            ends: loan.ends,
            terms: json!({
                "what": "x0x-symphony loan", "version": 1, "model": loan.name,
                "api": "openai", "ends": loan.ends, "limits": loan.limits,
            }),
            used,
            turns: Arc::clone(&self.turns),
            rest: Arc::clone(&self.rest),
        };
        let mut doors = self.doors();
        if doors.closed {
            return Err(Error::X0x("the daemon is stopping".to_owned()));
        }
        if doors.open.contains_key(id) || !state.saved.loans.contains_key(id) {
            return Err(Error::X0x("it was taken back meanwhile".to_owned()));
        }
        let door = service::open(held, lent)?;
        doors.open.insert(id.to_owned(), Some(door));
        Ok(())
    }

    fn view(&self, state: &State, id: &str, loan: &Loan) -> LoanView {
        let used = state.used.get(id);
        let own = loan.ending.as_ref().or_else(|| state.problems.get(id));
        let problems: Vec<&str> = own
            .into_iter()
            .chain(&state.trouble)
            .map(String::as_str)
            .chain(self.rest.why().map(|why| match why {
                PAUSED => "you paused it",
                _ => "this computer runs on its battery",
            }))
            .collect();
        LoanView {
            id: id.to_owned(),
            offer: loan.grant.as_deref().map(offer_id),
            model: loan.name.clone(),
            to: loan.to.clone(),
            agent: loan.agent.clone(),
            ends: loan.ends,
            limits: loan.limits,
            today: used.map(|used| used.today()).unwrap_or_default(),
            open: matches!(self.doors().open.get(id), Some(Some(_))),
            problem: (!problems.is_empty()).then(|| problems.join(". ")),
        }
    }

    fn save(&self, saved: &Saved) -> Result<()> {
        save(&self.folder.join("loans.json"), saved)
    }

    async fn put_right(&self, state: &mut State) -> Result<()> {
        Self::check_agent(&state.saved, &self.x0xd.agent().await?)?;
        let grants = self.x0xd.grants().await?;
        for (id, loan) in &state.saved.loans.clone() {
            if state.making.contains(id) {
                continue;
            }
            let granted = grants
                .iter()
                .any(|grant| grant.active && Some(&grant.id) == loan.grant.as_ref());
            let over = match &loan.ending {
                Some(why) => Some(why.as_str()),
                None if loan.ends <= now() => Some("it has ended"),
                None if loan.grant.is_none() => Some("it could not be set up"),
                None if !granted => Some("its grant was taken back in x0x"),
                None => None,
            };
            if let Some(why) = over {
                self.take_back(state, id, why).await;
                continue;
            }
            state.problems.remove(id);
            if self.doors().open.contains_key(id) {
                continue;
            }
            let opened = match hold(loan.port).await {
                Ok(held) => self.open(state, id, loan, held),
                Err(_) => Err(Error::X0x(format!(
                    "another program uses its port, {}",
                    loan.port
                ))),
            };
            if let Err(error) = opened {
                state.problems.insert(id.clone(), error.to_string());
            }
        }
        self.put_entries_right().await
    }

    /// x0xd's list has a line for each open door, and no other line of ours.
    async fn put_entries_right(&self) -> Result<()> {
        self.untidy.store(true, Ordering::Relaxed);
        let mut wanted: BTreeMap<String, (LetsIn, u16)> = {
            let doors = self.doors();
            let loans = doors.open.iter().filter_map(|(id, door)| {
                Some((self.note(id), (LetsIn::Grant, door.as_ref()?.port())))
            });
            let home = doors.home.iter();
            let home = home.map(|door| (self.note(HOME), (LetsIn::Owner, door.port())));
            loans.chain(home).collect()
        };
        let mut result = Ok(());
        for entry in self.x0xd.entries().await? {
            if entry.note.starts_with(&self.mark) && wanted.remove(&entry.note).is_none() {
                // One that cannot be removed must not keep the others.
                result = self.x0xd.remove_entry(&entry.id).await.and(result);
            }
        }
        for (note, (who, port)) in wanted {
            if !self.doors().closed {
                result = self.x0xd.add_entry(who, port, &note).await.and(result);
            }
        }
        self.untidy.store(result.is_err(), Ordering::Relaxed);
        result
    }

    /// Our line in x0xd's list for this loan, or for [`HOME`].
    fn note(&self, id: &str) -> String {
        format!("{}{id}", self.mark)
    }

    /// Cut the friend off, then have x0xd forget the loan. Returns whether it
    /// has.
    async fn take_back(&self, state: &mut State, id: &str, why: &str) -> bool {
        let making = state.making.contains(id);
        if !making {
            let door = self.doors().open.remove(id).flatten();
            if let Some(door) = door {
                door.close().await;
            }
        }
        state.problems.remove(id);
        let Some(loan) = state.saved.loans.get_mut(id) else {
            return true;
        };
        loan.ending.get_or_insert_with(|| why.to_owned());
        let loan = loan.clone();
        if let Err(error) = self.save(&state.saved) {
            tracing::warn!(%error, "cannot write down that a loan has ended");
        }
        if making {
            // `lend` sees it once it has the grant, and takes that back too.
            return false;
        }
        let forgotten = match self.tell_x0xd(id, &loan).await {
            Ok(()) => self.drop_loan(state, id),
            Err(error) => Err(error),
        };
        if let Err(error) = &forgotten {
            tracing::warn!(%error, loan = id, "a loan is closed, but not forgotten yet");
        }
        forgotten.is_ok()
    }

    async fn tell_x0xd(&self, id: &str, loan: &Loan) -> Result<()> {
        if let Some(grant) = &loan.grant {
            self.x0xd.revoke(grant).await?;
        } else {
            // The answer with its id may have been lost.
            for grant in self.x0xd.grants().await? {
                if grant.active
                    && grant.ports == [u64::from(loan.port)]
                    && grant.to.as_ref() == Some(&loan.agent)
                {
                    self.x0xd.revoke(&grant.id).await?;
                }
            }
        }
        let line = self.note(id);
        for entry in self.x0xd.entries().await? {
            if entry.note == line {
                self.x0xd.remove_entry(&entry.id).await?;
            }
        }
        Ok(())
    }

    /// Remove what we know of a loan that is over.
    fn drop_loan(&self, state: &mut State, id: &str) -> Result<()> {
        let Some(loan) = state.saved.loans.remove(id) else {
            return Ok(());
        };
        if let Err(error) = self.save(&state.saved) {
            state.saved.loans.insert(id.to_owned(), loan);
            return Err(error);
        }
        self.doors().open.remove(id);
        match state.used.remove(id) {
            Some(used) => used.forget(),
            None => drop(std::fs::remove_file(used_file(&self.folder, id))),
        }
        Ok(())
    }
}

fn used_file(folder: &Path, id: &str) -> PathBuf {
    folder.join(format!("used-{id}.json"))
}

/// Some servers list models that a provider runs, on the owner's account.
fn in_a_cloud(model: &str) -> bool {
    let name = model.to_lowercase();
    name.ends_with("-cloud") || name.ends_with(":cloud")
}

fn no_model(model: &str, offered: &[String]) -> Error {
    let offered = crate::gateway::name_models(offered);
    Error::config("model", format!("no server here has {model:?}. {offered}"))
}

/// Two daemons on one folder would undo each other's work.
pub(crate) fn hold_folder(folder: &Path, lock: &str) -> Result<std::fs::File> {
    let file = folder.join(lock);
    let lock = std::fs::create_dir_all(folder)
        .and_then(|()| std::fs::File::create(&file))
        .map_err(|error| Error::io(&file, error))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(std::fs::TryLockError::WouldBlock) => Err(Error::FolderInUse(folder.to_owned())),
        Err(std::fs::TryLockError::Error(error)) => Err(Error::io(file, error)),
    }
}

fn sign_in(key_file: Option<&Path>) -> SignIn {
    key_file.map_or(SignIn::None, |path| SignIn::File {
        path: expand(path),
        renew: None,
    })
}

/// Some servers name a model by its place on the disk, which is nobody's
/// business.
fn name_for_friend(model: &str) -> String {
    let place = model.starts_with(['/', '~', '.'])
        || model.contains('\\')
        || Path::new(model)
            .extension()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("gguf"));
    let name = if place {
        model.rsplit(['/', '\\']).find(|part| !part.is_empty())
    } else {
        None
    };
    short(name.unwrap_or(model))
}

async fn free_port(saved: &Saved) -> Result<(u16, TcpListener)> {
    // From anywhere in the range, so that a port is not soon used again.
    let first = rand::random_range(PORTS);
    for port in (first..PORTS.end).chain(PORTS.start..first) {
        if saved.loans.values().all(|loan| loan.port != port) {
            if let Ok(held) = hold(port).await {
                return Ok((port, held));
            }
        }
    }
    Err(Error::X0x("no port is free for another loan".to_owned()))
}
