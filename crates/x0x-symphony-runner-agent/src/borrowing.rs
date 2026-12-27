//! Uses a model that a friend lends over x0x.
//!
//! The friend's x0x grant names a port on their machine. While a job runs,
//! x0xd leads a port here to it. The gateway adds the loan's key, so the key is
//! never in the agent's hands, and the sandbox keeps that port closed to it.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::Duration,
};

use futures_util::StreamExt;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use x0x_symphony_core::sha256_hex;

use crate::{
    acp::short,
    config::ModelSpec,
    credential::{Secret, SignIn},
    files::{load, save},
    gateway::said,
    lending::{client, hold_folder, now, Day, DayLimits, ENDED, PORTS, RESTS, USED_UP},
    reach::Reach,
    terms::Meter,
    x0xd::{contact, ports, Contact, LetIn, Received, X0xd},
    Error, Result,
};

const BORROWED: &str = "borrowed.json";
const WAYS: &str = "forwards.json";
const LET_IN: &str = "let-in.json";
/// How long the lender has to state the terms, x0x's way to them included.
const TERMS_LIMIT: Duration = Duration::from_secs(20);
/// A new way through x0x may need a moment.
const TRIES: u32 = 3;
const BETWEEN_TRIES: Duration = Duration::from_secs(1);
const LARGEST_TERMS: usize = 16 * 1024;
const LONGEST_MODEL: usize = 128;
const LONGEST_NAME: usize = 40;

/// A model that a friend offers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Offer {
    /// Its name on this machine. The grant's own id is the key of the loan.
    pub id: String,
    /// The x0x agent that lends.
    pub lender: String,
    /// The lender's name in the contacts.
    pub lender_name: Option<String>,
    /// Whether x0x trusts the lender. It connects us to nobody else.
    pub trusted: bool,
    /// When it ends, in seconds since 1970.
    pub ends: u64,
}

/// An offer, and what its lender says about it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OfferTerms {
    /// The offer.
    pub offer: Offer,
    /// The model.
    pub model: String,
    /// What we may use on one day.
    pub limits: DayLimits,
    /// What we used today.
    pub today: Day,
}

/// An offer that the owner takes.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NewBorrow {
    /// The offer.
    pub offer: String,
    /// The model that the owner saw in its terms.
    pub model: String,
    /// What to call it here. Without it, a name is made from the model's.
    #[serde(default)]
    pub name: Option<String>,
}

/// A borrowed model, as its owner sees it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BorrowedView {
    /// Its name on this machine.
    pub name: String,
    /// The offer that it came from.
    pub offer: String,
    /// The model.
    pub model: String,
    /// The x0x agent that lends.
    pub lender: String,
    /// The lender's name in the contacts.
    pub lender_name: Option<String>,
    /// When it ends, in seconds since 1970.
    pub ends: u64,
    /// Why it cannot be used.
    pub problem: Option<String>,
}

/// What friends offer, and what is borrowed.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Borrowings {
    /// Offers that are not borrowed yet.
    pub offers: Vec<Offer>,
    /// Borrowed models.
    pub borrowed: Vec<BorrowedView>,
    /// What the owner has to do in x0x before any of them can be used.
    pub problem: Option<String>,
}

/// A borrowed model, in `borrowed.json`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Borrowed {
    model: String,
    lender: String,
    port: u16,
    /// The grant's id. It is also the key of the loan, so it is never shown.
    grant: String,
    ends: u64,
}

/// A port of ours that leads to a lender, in `forwards.json`. x0xd cannot keep
/// a note of whose it is.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Way {
    local: String,
    lender: String,
    port: u16,
}

/// A job that uses a loan now.
struct User {
    loan: String,
    meter: Weak<Meter>,
}

#[derive(Default)]
struct State {
    borrowed: BTreeMap<String, Borrowed>,
    ways: Vec<Way>,
    /// What x0xd was told of each lender, and has to forget with their last
    /// loan. It is written down first.
    let_in: BTreeMap<String, LetIn>,
    users: Vec<User>,
}

struct Inner {
    folder: PathBuf,
    x0xd: X0xd,
    client: reqwest::Client,
    state: Mutex<State>,
    /// Held while x0xd is told whom to connect us with.
    changing: tokio::sync::Mutex<()>,
    /// Held as long as we run.
    _only_one: std::fs::File,
}

/// The models that friends lend to this machine's owner.
#[derive(Clone)]
pub struct Borrowing(Arc<Inner>);

/// What a lender answers to `GET /loan`.
#[derive(Deserialize)]
struct Answer {
    what: String,
    version: u32,
    model: String,
    api: String,
    ends: u64,
    #[serde(default)]
    limits: DayLimits,
    #[serde(default)]
    today: Day,
    /// Why nothing is answered for now.
    #[serde(default)]
    rest: Option<String>,
}

/// An open way to a lender. It closes when this is dropped.
struct OpenWay {
    inner: Arc<Inner>,
    way: Way,
    /// Whether x0xd said that it is open. If not, it can still open it later.
    is_open: bool,
}

/// A borrowed model that a job uses.
pub(crate) struct Route {
    way: OpenWay,
    loan: Borrowed,
    name: String,
}

impl Borrowing {
    /// Read what is borrowed from `data_dir`.
    ///
    /// # Errors
    ///
    /// Returns an error when the files cannot be used, or another daemon uses
    /// them.
    pub fn new(data_dir: &Path, x0xd_url: &str, x0xd_token: Option<String>) -> Result<Self> {
        let folder = data_dir.join("lending");
        let only_one = hold_folder(&folder, "borrow-lock")?;
        // The sandbox wants to know exactly which file it keeps closed.
        let folder = std::fs::canonicalize(&folder).map_err(|error| Error::io(&folder, error))?;
        let state = State {
            borrowed: load(&folder.join(BORROWED))?,
            ways: load(&folder.join(WAYS))?,
            let_in: load(&folder.join(LET_IN))?,
            users: Vec::new(),
        };
        Ok(Self(Arc::new(Inner {
            folder,
            x0xd: X0xd::new(x0xd_url, x0xd_token)?,
            client: client()?,
            state: Mutex::new(state),
            changing: tokio::sync::Mutex::default(),
            _only_one: only_one,
        })))
    }

    /// Close the ways that an earlier daemon left open. Call it before any job
    /// starts.
    ///
    /// # Errors
    ///
    /// Returns an error when x0xd did not answer. The next start tries again.
    pub async fn tidy(&self) -> Result<()> {
        self.close_ways(true).await
    }

    /// Close every way. Call it when no job runs any more.
    ///
    /// # Errors
    ///
    /// Returns an error when x0xd did not answer. The next start tries again.
    pub async fn close(&self) -> Result<()> {
        self.close_ways(false).await
    }

    async fn close_ways(&self, all_settled: bool) -> Result<()> {
        let left = self.0.state().ways.clone();
        let closing = left.iter().map(|way| self.0.close(way, all_settled));
        let closed = futures_util::future::join_all(closing).await;
        closed.into_iter().collect()
    }

    /// What friends offer, and what is borrowed. This asks no lender.
    ///
    /// # Errors
    ///
    /// Returns an error when x0xd does not answer.
    pub async fn list(&self) -> Result<Borrowings> {
        {
            let _changing = self.0.changing.lock().await;
            self.settle().await;
        }
        let borrowed = self.0.state().borrowed.clone();
        let connect = async { Ok(self.0.x0xd.check_connect().await.err()) };
        let (received, contacts, problem) =
            tokio::try_join!(self.0.x0xd.received(), self.0.x0xd.contacts(), connect)?;
        let taken = |grant: &str| borrowed.values().any(|loan| loan.grant == grant);
        let offers = received.iter().filter(|grant| !taken(&grant.id));
        let offers = offers
            .filter_map(|grant| Some(offer(grant, loan_in(grant)?.0, &contacts)))
            .collect();
        let view = |(name, loan): (&String, &Borrowed)| {
            let problem = if received.iter().any(|grant| grant.id == loan.grant) {
                (!is_trusted(&contacts, &loan.lender)).then(|| self.not_trusted(&loan.lender))
            } else {
                Some("it has ended, or its lender took it back".to_owned())
            };
            loan.view(name, name_of(&contacts, &loan.lender), problem)
        };
        Ok(Borrowings {
            offers,
            borrowed: borrowed.iter().map(view).collect(),
            problem: problem.map(|error| error.to_string()),
        })
    }

    /// Ask the lender of an offer for its terms.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no such offer, x0x may not connect to the
    /// lender yet, or they do not answer.
    pub async fn terms(&self, id: &str) -> Result<OfferTerms> {
        self.ask_for(id).await.map(|(terms, _loan)| terms)
    }

    /// Take an offer. Jobs can use it once the owner's `agents.yaml` says so.
    ///
    /// # Errors
    ///
    /// Returns an error when the terms cannot be had or the model is another
    /// one by now, or the name is taken.
    pub async fn borrow(&self, wish: NewBorrow) -> Result<BorrowedView> {
        let name = match &wish.name {
            Some(name) => name.clone(),
            None => name_from(&wish.model),
        };
        if !is_plain(&name, LONGEST_NAME, b"-_") {
            return Err(Error::config(
                "name",
                format!("must be at most {LONGEST_NAME} letters, digits, '-' and '_'"),
            ));
        }
        let (terms, loan) = self.ask_for(&wish.offer).await?;
        if terms.model != wish.model {
            return Err(Error::config(
                "model",
                format!("the lender now offers {}. Look at it again", terms.model),
            ));
        }
        let mut state = self.0.state();
        if state.borrowed.contains_key(&name) {
            return Err(Error::config(
                "name",
                format!("something borrowed is called {name} already. Choose another with --as"),
            ));
        }
        if state.borrowed.values().any(|old| old.grant == loan.grant) {
            return Err(Error::config("offer", "is borrowed already"));
        }
        let view = loan.view(&name, terms.offer.lender_name, None);
        let mut next = state.borrowed.clone();
        next.insert(name, loan);
        self.0.save_borrowed(&mut state, next)?;
        Ok(view)
    }

    /// Give a borrowed model back. Jobs that use it stop. The lender is not
    /// told, and still offers it.
    ///
    /// # Errors
    ///
    /// Returns an error when nothing borrowed has this name, or when the file
    /// cannot be written.
    pub fn give_back(&self, name: &str) -> Result<()> {
        let mut state = self.0.state();
        let mut next = state.borrowed.clone();
        if next.remove(name).is_none() {
            return Err(Error::UnknownLoan(short(name)));
        }
        self.0.save_borrowed(&mut state, next)?;
        for user in state.users.extract_if(.., |user| user.loan == name) {
            if let Some(meter) = user.meter.upgrade() {
                meter.wait(format!("the borrowed model {name} was given back"));
            }
        }
        Ok(())
    }

    /// Ask for the terms of an offer, also of a lender that x0x does not connect
    /// us with yet. It does so for this one question only.
    ///
    /// # Errors
    ///
    /// Like [`Self::terms`], and when x0x refuses the lender.
    pub async fn look(&self, id: &str) -> Result<OfferTerms> {
        self.connected(id, self.terms(id)).await
    }

    /// Take an offer, and have x0x connect us with its lender for as long as we
    /// have it.
    ///
    /// # Errors
    ///
    /// Like [`Self::borrow`], and when x0x refuses the lender.
    pub async fn take(&self, wish: NewBorrow) -> Result<BorrowedView> {
        let offer = wish.offer.clone();
        self.connected(&offer, self.borrow(wish)).await
    }

    /// Give a borrowed model back, close the way to it, and have x0x forget what
    /// [`Self::take`] told it. If x0xd does not answer now, that happens the next
    /// time.
    ///
    /// # Errors
    ///
    /// Returns an error when nothing borrowed has this name, or when the file
    /// cannot be written.
    pub async fn leave(&self, name: &str) -> Result<()> {
        let _changing = self.0.changing.lock().await;
        let loan = self.0.state().borrowed.get(name).cloned();
        self.give_back(name)?;
        if let Some(loan) = loan {
            // It leads nowhere without the key, and x0xd forgets it when it stops.
            if let Err(error) = self.close_open(&loan).await {
                tracing::warn!(%error, "a way to a lender may still be open");
            }
        }
        self.settle().await;
        Ok(())
    }

    async fn close_open(&self, loan: &Borrowed) -> Result<()> {
        for way in self.0.x0xd.forwards_to(&loan.lender, loan.port).await? {
            self.0.x0xd.remove_forward(&way).await?;
        }
        Ok(())
    }

    /// Do `what` while x0x connects us with the lender of an offer. It goes on
    /// doing so only if something is borrowed from them then.
    async fn connected<T>(&self, id: &str, what: impl Future<Output = Result<T>>) -> Result<T> {
        let _changing = self.0.changing.lock().await;
        self.settle().await;
        let received = self.0.x0xd.received().await?;
        let (_, (lender, _)) = find_offer(&received, id)?;
        let done = match self.let_in(lender).await {
            Ok(()) => what.await,
            Err(error) => Err(error),
        };
        self.settle().await;
        done
    }

    async fn let_in(&self, lender: &str) -> Result<()> {
        let Some(mut change) = self.0.x0xd.way_in(lender).await? else {
            return Ok(());
        };
        {
            let mut state = self.0.state();
            let mut next = state.let_in.clone();
            if let Some(first) = next.get(lender) {
                change = change.since(first);
            }
            next.insert(lender.to_owned(), change.clone());
            save(&self.0.folder.join(LET_IN), &next)?;
            state.let_in = next;
        }
        self.0.x0xd.let_in(lender, &change).await
    }

    /// Have x0xd forget the lenders of whom we have nothing any more. Whatever
    /// fails is tried again the next time.
    async fn settle(&self) {
        let over: Vec<(String, LetIn)> = {
            let state = self.0.state();
            let needed = |lender: &str| {
                let mut loans = state.borrowed.values();
                loans.any(|loan| loan.lender == lender && loan.ends > now())
            };
            let noted = state.let_in.iter().filter(|(lender, _)| !needed(lender));
            noted.map(|(a, b)| (a.clone(), b.clone())).collect()
        };
        for (lender, change) in over {
            let told = self.0.x0xd.let_out(&lender, &change).await;
            let noted = told.and_then(|()| {
                let mut state = self.0.state();
                state.let_in.remove(&lender);
                save(&self.0.folder.join(LET_IN), &state.let_in)
            });
            if let Err(error) = noted {
                tracing::warn!(%error, "x0x still expects a lender of whom nothing is borrowed");
            }
        }
    }

    /// A way to a borrowed model that stays open for the next one who asks, until
    /// it is given back or x0xd restarts. Its port wants the key of the loan.
    ///
    /// # Errors
    ///
    /// Says why it cannot be used now.
    pub async fn reach(&self, name: &str) -> Result<Reach> {
        let loan = self.0.state().borrowed.get(name).cloned();
        let loan = loan.ok_or_else(|| Error::UnknownLoan(short(name)))?;
        let (received, contacts, ()) = tokio::try_join!(
            self.0.x0xd.received(),
            self.0.x0xd.contacts(),
            self.0.x0xd.check_connect()
        )?;
        let lent = |grant: &Received| grant.id == loan.grant && grant.ends > now();
        if !received.iter().any(lent) {
            return Err(Error::X0x(format!(
                "the loan of {} has ended, or its lender took it back",
                loan.model
            )));
        }
        if !is_trusted(&contacts, &loan.lender) {
            return Err(Error::X0x(self.not_trusted(&loan.lender)));
        }
        // Before x0xd is asked, or one that closes meanwhile would be taken for a
        // lasting one.
        let closing = self.0.state().ways.clone();
        let open = self.0.x0xd.forwards_to(&loan.lender, loan.port).await?;
        let mine = |way: &&String| {
            // The key of the loan goes there.
            let here = way.parse::<SocketAddr>();
            here.is_ok_and(|here| here.ip().is_loopback())
                && !closing.iter().any(|other| other.local == **way)
        };
        let local = if let Some(way) = open.iter().find(mine) {
            way.clone()
        } else {
            let way = format!("{}:{}", Ipv4Addr::LOCALHOST, free_port().await?);
            self.0.x0xd.forward(&way, &loan.lender, loan.port).await?;
            way
        };
        Ok(Reach::new(&local, loan.model, Secret::new(loan.grant)))
    }

    /// Open the way to a borrowed model for one job, whose `meter` stops it if
    /// the loan is given back.
    ///
    /// # Errors
    ///
    /// Says why the job has to wait. Everybody who sees the job can read that,
    /// so it neither names the lender nor any place on this machine.
    pub(crate) async fn open(
        &self,
        name: &str,
        meter: &Arc<Meter>,
    ) -> std::result::Result<Route, String> {
        // x0xd's own words, and those about files, are only for the log.
        let unclear = |error: Error| {
            tracing::warn!(%error, loan = name, "a job cannot use a borrowed model now");
        };
        let Some(loan) = self.0.state().borrowed.get(name).cloned() else {
            return Err(format!(
                "nothing is borrowed under the name {name}. `x0x-symphony borrow` shows what \
                 friends offer"
            ));
        };
        let model = &loan.model;
        let (received, contacts, connect) =
            tokio::try_join!(self.0.x0xd.received(), self.0.x0xd.contacts(), async {
                Ok(self.0.x0xd.check_connect().await)
            },)
            .map_err(|error| {
                unclear(error);
                format!("x0x cannot say whether {model} is still lent. The daemon's log says more")
            })?;
        if !received.iter().any(|grant| grant.id == loan.grant) {
            return Err(format!(
                "the loan of {model} has ended, or its lender took it back"
            ));
        }
        if connect.is_err() || !is_trusted(&contacts, &loan.lender) {
            return Err(format!(
                "x0x may not connect to the lender of {model}. `x0x-symphony borrow` says what \
                 to do"
            ));
        }
        let way = OpenWay::open(&self.0, &loan.lender, loan.port).await;
        let way = way.map_err(|error| {
            unclear(error);
            format!("x0x cannot open the way to the lender of {model}. The daemon's log says more")
        })?;
        let route = Route {
            way,
            loan,
            name: name.to_owned(),
        };
        if let Some(why) = route.problem().await {
            return Err(why);
        }
        let mut state = self.0.state();
        // Another one can have the same name by now.
        let now = state.borrowed.get(name).map(|now| &now.grant);
        if now != Some(&route.loan.grant) {
            return Err(format!("the borrowed model {name} was given back"));
        }
        state.users.retain(|user| user.meter.strong_count() > 0);
        state.users.push(User {
            loan: name.to_owned(),
            meter: Arc::downgrade(meter),
        });
        drop(state);
        Ok(route)
    }

    async fn ask_for(&self, id: &str) -> Result<(OfferTerms, Borrowed)> {
        let (received, contacts, ()) = tokio::try_join!(
            self.0.x0xd.received(),
            self.0.x0xd.contacts(),
            self.0.x0xd.check_connect(),
        )?;
        let (grant, (lender, port)) = find_offer(&received, id)?;
        if !is_trusted(&contacts, lender) {
            return Err(Error::X0x(self.not_trusted(lender)));
        }
        let way = OpenWay::open(&self.0, lender, port).await?;
        let answer = way.ask(&grant.id).await.map_err(|silence| {
            Error::X0x(match silence {
                Silence::Away => "the lender does not answer. Their machine may be off".to_owned(),
                Silence::Said(why) => why,
            })
        })?;
        let loan = Borrowed {
            model: answer.model.clone(),
            lender: lender.to_owned(),
            port,
            grant: grant.id.clone(),
            ends: grant.ends,
        };
        let terms = OfferTerms {
            offer: offer(grant, lender, &contacts),
            model: answer.model,
            limits: answer.limits,
            today: answer.today,
        };
        Ok((terms, loan))
    }

    /// Why x0x does not connect us with a lender, and what to do about it.
    fn not_trusted(&self, lender: &str) -> String {
        if self.0.state().let_in.contains_key(lender) {
            return "x0x does not connect you with this lender any more. Give the model back, and \
                    take it again"
                .to_owned();
        }
        format!(
            "x0x connects you only with agents that you trust, and you do not trust this lender \
             yet. If you know that this agent is your friend's, run `x0x trust set {lender} \
             trusted`. x0x then trusts them in other ways too: for example, their messages may \
             wake agents that you enrolled in x0x"
        )
    }

    /// The file with the keys of the loans.
    pub(crate) fn file(&self) -> PathBuf {
        self.0.folder.join(BORROWED)
    }
}

impl Borrowed {
    fn view(
        &self,
        name: &str,
        lender_name: Option<String>,
        problem: Option<String>,
    ) -> BorrowedView {
        BorrowedView {
            name: name.to_owned(),
            offer: offer_id(&self.grant),
            model: self.model.clone(),
            lender: self.lender.clone(),
            lender_name,
            ends: self.ends,
            problem,
        }
    }
}

impl Inner {
    /// Valid at every step, so a panic elsewhere is no reason to stop.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save_borrowed(&self, state: &mut State, next: BTreeMap<String, Borrowed>) -> Result<()> {
        save(&self.folder.join(BORROWED), &next)?;
        state.borrowed = next;
        Ok(())
    }

    fn save_ways(&self, state: &State) -> Result<()> {
        save(&self.folder.join(WAYS), &state.ways)
    }

    /// Close a way of ours, and forget it once it is closed. The same port can
    /// lead somewhere else by now. One that x0xd does not know is forgotten only
    /// if it `is_settled`: x0xd can still be opening it, and then the next start
    /// closes it.
    async fn close(&self, way: &Way, is_settled: bool) -> Result<()> {
        let open = self.x0xd.forwards_to(&way.lender, way.port).await?;
        if open.contains(&way.local) {
            self.x0xd.remove_forward(&way.local).await?;
        } else if !is_settled {
            return Ok(());
        }
        let mut state = self.state();
        state.ways.retain(|other| other != way);
        self.save_ways(&state)
    }

    /// Choose a port of ours for a way to a lender. It is written down before
    /// x0xd opens it, so that a crash leaves nothing behind.
    async fn plan_way(&self, lender: &str, port: u16) -> Result<Way> {
        loop {
            let way = Way {
                local: format!("{}:{}", Ipv4Addr::LOCALHOST, free_port().await?),
                lender: lender.to_owned(),
                port,
            };
            let mut state = self.state();
            // Two that ask at the same time can be told the same port.
            if state.ways.iter().any(|other| other.local == way.local) {
                continue;
            }
            state.ways.push(way.clone());
            if let Err(error) = self.save_ways(&state) {
                state.ways.pop();
                return Err(error);
            }
            return Ok(way);
        }
    }
}

/// Why there are no terms.
enum Silence {
    /// No answer, or none that makes sense.
    Away,
    /// The reason, for the owner.
    Said(String),
}

impl OpenWay {
    async fn open(inner: &Arc<Inner>, lender: &str, port: u16) -> Result<Self> {
        let mut open = Self {
            inner: Arc::clone(inner),
            way: inner.plan_way(lender, port).await?,
            is_open: false,
        };
        let local = &open.way.local;
        inner.x0xd.forward(local, lender, port).await?;
        open.is_open = true;
        Ok(open)
    }

    async fn ask(&self, key: &str) -> std::result::Result<Answer, Silence> {
        let asking = async {
            for _ in 1..TRIES {
                match self.ask_once(key).await {
                    Err(Silence::Away) => tokio::time::sleep(BETWEEN_TRIES).await,
                    answer => return answer,
                }
            }
            self.ask_once(key).await
        };
        tokio::time::timeout(TERMS_LIMIT, asking)
            .await
            .unwrap_or(Err(Silence::Away))
    }

    async fn ask_once(&self, key: &str) -> std::result::Result<Answer, Silence> {
        let request = self
            .inner
            .client
            .get(format!("http://{}/loan", self.way.local));
        let answer = request.bearer_auth(key).send().await;
        let answer = answer.map_err(|_error| Silence::Away)?;
        let status = answer.status();
        let mut text = Vec::new();
        let mut parts = answer.bytes_stream();
        while let Some(part) = parts.next().await {
            text.extend_from_slice(&part.map_err(|_error| Silence::Away)?);
            if text.len() > LARGEST_TERMS {
                return Err(Silence::Said(strange()));
            }
        }
        if !status.is_success() {
            let why = over(status, &String::from_utf8_lossy(&text));
            return Err(Silence::Said(why.unwrap_or_else(strange)));
        }
        let answer: Answer =
            serde_json::from_slice(&text).map_err(|_error| Silence::Said(strange()))?;
        if answer.what != "x0x-symphony loan" || answer.version != 1 || answer.api != "openai" {
            return Err(Silence::Said(strange()));
        }
        // It becomes part of the agent's settings and arguments.
        if !is_plain(&answer.model, LONGEST_MODEL, b"-_.:/@+") {
            return Err(Silence::Said(
                "the lender's model has a name with characters that are not safe to use".to_owned(),
            ));
        }
        Ok(answer)
    }
}

impl Drop for OpenWay {
    fn drop(&mut self) {
        let (inner, way, is_open) = (Arc::clone(&self.inner), self.way.clone(), self.is_open);
        // Nobody waits for x0xd here. If this fails, or the daemon ends first,
        // the next start closes it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Err(error) = inner.close(&way, is_open).await {
                    tracing::warn!(%error, "a way to a lender is still open");
                }
            });
        }
    }
}

impl Route {
    /// What the gateway needs to know.
    pub(crate) fn model(&self, made_up_keys: BTreeSet<String>) -> ModelSpec {
        ModelSpec {
            loan: Some(self.name.clone()),
            url: format!("http://{}/v1", self.way.way.local),
            id: self.loan.model.clone(),
            sign_in: SignIn::Held(Secret::new(self.loan.grant.clone())),
            made_up_keys,
            ..ModelSpec::default()
        }
    }

    /// The x0x agent that lends.
    pub(crate) fn lender(&self) -> &str {
        &self.loan.lender
    }

    /// Ask the lender whether the job can go on, and if not, why.
    pub(crate) async fn problem(&self) -> Option<String> {
        let model = &self.loan.model;
        let why = match self.way.ask(&self.loan.grant).await {
            Err(Silence::Away) => {
                return Some(format!(
                    "the lender of {model} does not answer. Their machine may be off or offline, \
                     or they took the loan back"
                ))
            }
            Err(Silence::Said(why)) => why,
            Ok(answer) if answer.model != *model => {
                return Some(format!(
                    "the lender of {model} now offers {} instead. If that is fine, run \
                     `x0x-symphony return {}` and borrow it again",
                    answer.model, self.name
                ))
            }
            Ok(answer) if answer.ends <= now() => ENDED.to_owned(),
            Ok(answer) if !answer.limits.allow(&answer.today) => used_up_text(),
            Ok(Answer {
                rest: Some(why), ..
            }) if RESTS.contains(&why.as_str()) => why,
            Ok(_) => return None,
        };
        Some(format!("the borrowed model {model}: {why}"))
    }
}

/// Whether a lender's refusal means that the loan is over, or is for today. A
/// request can also be refused for what is in it, or because others wait.
pub(crate) fn over(status: StatusCode, text: &str) -> Option<String> {
    match (status, said(text).as_deref()) {
        (StatusCode::UNAUTHORIZED, _) => {
            Some("the lender says that it is not your loan".to_owned())
        }
        // It can end while a request waits its turn.
        (StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS, Some(ENDED)) => {
            Some(ENDED.to_owned())
        }
        (StatusCode::TOO_MANY_REQUESTS, Some(USED_UP)) => Some(used_up_text()),
        (StatusCode::TOO_MANY_REQUESTS, Some(why)) if RESTS.contains(&why) => Some(why.to_owned()),
        _ => None,
    }
}

fn used_up_text() -> String {
    format!("{USED_UP}. Counting begins again at midnight UTC")
}

fn strange() -> String {
    "the lender's answer is not one that this version understands".to_owned()
}

/// The offer with this short id, its lender and their port.
fn find_offer<'a>(received: &'a [Received], id: &str) -> Result<(&'a Received, (&'a str, u16))> {
    received
        .iter()
        .filter(|grant| offer_id(&grant.id) == id)
        .find_map(|grant| Some((grant, loan_in(grant)?)))
        .ok_or_else(|| Error::config(short(id), "is not on offer"))
}

/// The lender and the port, if this is a grant that `lend` makes: one agent,
/// one port among those that are used for loans, and nothing else.
fn loan_in(grant: &Received) -> Option<(&str, u16)> {
    let ([lender], [cap]) = (grant.agents.as_slice(), grant.caps.as_slice()) else {
        return None;
    };
    let only_connects = cap.as_object().is_some_and(|cap| cap.len() == 1);
    let mut ports = ports(cap);
    let (Some(port), None) = (ports.next(), ports.next()) else {
        return None;
    };
    let port = u16::try_from(port).ok()?;
    (only_connects && PORTS.contains(&port) && grant.ends > now()).then_some((lender, port))
}

fn offer(grant: &Received, lender: &str, contacts: &[Contact]) -> Offer {
    Offer {
        id: offer_id(&grant.id),
        lender: lender.to_owned(),
        lender_name: name_of(contacts, lender),
        trusted: is_trusted(contacts, lender),
        ends: grant.ends,
    }
}

/// Says which grant is meant without giving its id away.
pub(crate) fn offer_id(grant: &str) -> String {
    sha256_hex(format!("offer {grant}").as_bytes())
        .chars()
        .take(8)
        .collect()
}

fn name_of(contacts: &[Contact], agent: &str) -> Option<String> {
    contact(contacts, agent)?.name.as_deref().map(short)
}

fn is_trusted(contacts: &[Contact], agent: &str) -> bool {
    contact(contacts, agent).is_some_and(|contact| contact.trusted)
}

fn is_plain(text: &str, longest: usize, marks: &[u8]) -> bool {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || marks.contains(&byte);
    (1..=longest).contains(&text.len()) && !text.starts_with('-') && text.bytes().all(plain)
}

/// The last part of a model's name, without what a name cannot have.
fn name_from(model: &str) -> String {
    let last = model.rsplit('/').next().unwrap_or_default();
    let plain = last.chars().map(|c| match c {
        c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
        _ => '-',
    });
    let name: String = plain.take(LONGEST_NAME).collect();
    name.trim_matches('-').to_owned()
}

/// Picked here and not by x0xd, so that it is written down before x0xd opens it.
async fn free_port() -> Result<u16> {
    let port = async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        Ok(listener.local_addr()?.port())
    };
    port.await
        .map_err(|error: std::io::Error| Error::io("127.0.0.1", error))
}
