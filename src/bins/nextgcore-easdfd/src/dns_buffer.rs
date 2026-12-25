//! The DNS messages that wait for the SMF: the action BUFFER of TS 29.556 §5.2.3.4.1.
//!
//! A message is held until the SMF says what becomes of it, by a one-time rule with its
//! `dnsMsgId` (§5.2.3.2.4) or by a change of the DNS rules. The spec has no limit. Here there
//! are two, in number and in time (`easdf.dns.buffer_wait_ms`), and a message above one of them
//! goes on as without its rule: an SMF that hangs must not stop the DNS of its subscribers.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::sync::oneshot;

use crate::dns_rules::{Act, RuleSet};

/// Default of `easdf.dns.buffer_wait_ms`. Together with a forward it is less than the five
/// seconds after which most resolvers ask again.
pub const DEFAULT_BUFFER_WAIT: Duration = Duration::from_secs(2);

/// The most messages of one DNS context that wait.
const MAX_HELD: usize = 32;

/// What is to be done, and the DNS rules from now on.
type Instruction = (Act, Arc<RuleSet>);

/// A message as the rules see it.
#[derive(Debug, Clone)]
pub struct Message {
    pub response: bool,
    pub name: String,
    /// Those in a response.
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug)]
struct State {
    /// The rules of the context as they are now; `None` when it is gone.
    rules: Option<Arc<RuleSet>>,
    last_id: u64,
    waiting: HashMap<String, (Message, oneshot::Sender<Instruction>)>,
}

/// The messages of one DNS context that wait.
#[derive(Debug)]
pub struct HeldMessages(Mutex<State>);

/// What became of a message that was to be held.
#[derive(Debug)]
pub enum Hold {
    Waiting(Waiting),
    /// The rules have changed since the message came in: this holds now.
    Now(Instruction),
    /// The context is gone.
    Ended,
    /// Too many wait already.
    Full,
}

/// How the wait ended.
#[derive(Debug)]
pub enum End {
    Instructed(Instruction),
    /// The context is gone.
    Ended,
    /// The time is over.
    Late,
}

/// One message that waits. It is forgotten when this is dropped.
#[derive(Debug)]
pub struct Waiting {
    held: Arc<HeldMessages>,
    /// The `dnsMsgId`.
    pub id: String,
    instruction: oneshot::Receiver<Instruction>,
}

impl HeldMessages {
    pub fn new(rules: Option<Arc<RuleSet>>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(State {
            rules,
            last_id: 0,
            waiting: HashMap::new(),
        })))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Hold `message`, unless the rules as they are now say something else.
    pub fn hold(self: &Arc<Self>, message: Message) -> Hold {
        let mut state = self.state();
        let Some(rules) = state.rules.clone() else {
            return Hold::Ended;
        };
        let act = rules.act_for(&message);
        if act != Act::Buffer {
            return Hold::Now((act, rules));
        }
        if state.waiting.len() >= MAX_HELD {
            return Hold::Full;
        }
        state.last_id += 1;
        let id = state.last_id.to_string();
        let (tell, instruction) = oneshot::channel();
        state.waiting.insert(id.clone(), (message, tell));
        Hold::Waiting(Waiting {
            held: self.clone(),
            id,
            instruction,
        })
    }

    /// Take over `rules`, and tell the messages that wait. `one_time` has what to do with
    /// single ones; the others go by the rules, and still wait when that is BUFFER. An error,
    /// and nothing happens, when `one_time` does not fit to the messages that wait.
    pub fn update(&self, rules: Arc<RuleSet>, one_time: &[(String, Act)]) -> Result<(), String> {
        let mut state = self.state();
        for (n, (id, act)) in one_time.iter().enumerate() {
            let Some((message, _)) = state.waiting.get(id) else {
                return Err("no DNS message with the dnsMsgId of a one-time rule waits".into());
            };
            if message.response && !act.is_for_responses() {
                return Err("a one-time rule has an action that is for a DNS query".into());
            }
            if one_time[..n].iter().any(|(other, _)| other == id) {
                return Err("two one-time rules have the same dnsMsgId".into());
            }
        }
        for (id, (message, tell)) in std::mem::take(&mut state.waiting) {
            let own = one_time.iter().find(|(of, _)| *of == id);
            let act = own.map_or_else(|| rules.act_for(&message), |(_, act)| act.clone());
            if act == Act::Buffer {
                state.waiting.insert(id, (message, tell));
            } else {
                // It fails when the message has just stopped to wait.
                let _ = tell.send((act, rules.clone()));
            }
        }
        state.rules = Some(rules);
        Ok(())
    }

    /// The context is gone, and with it the session: nothing waits any longer.
    pub fn end(&self) {
        let mut state = self.state();
        state.rules = None;
        state.waiting.clear();
    }

    #[cfg(test)]
    pub fn count(&self) -> usize {
        self.state().waiting.len()
    }
}

impl Waiting {
    /// Wait for the SMF, at most until `limit` is over.
    pub async fn wait(mut self, limit: Duration) -> End {
        let ended = tokio::time::timeout(limit, &mut self.instruction).await;
        match ended {
            Ok(told) => told.map_or(End::Ended, End::Instructed),
            // From here on nobody can tell it, but somebody may just have.
            Err(_) if self.forget() => End::Late,
            Err(_) => self
                .instruction
                .try_recv()
                .map_or(End::Ended, End::Instructed),
        }
    }

    /// Whether it was still waiting.
    fn forget(&self) -> bool {
        self.held.state().waiting.remove(&self.id).is_some()
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.forget();
    }
}
