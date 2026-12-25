//! A MongoDB server for tests, on loopback: it does the driver's handshake, answers each
//! command as the test says, and can stop answering (#2930, #3164).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mongodb::bson::{doc, Document};

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;

type Answer = dyn Fn(&Document) -> Option<Document> + Send + Sync;

#[derive(Default)]
struct State {
    silent: AtomicBool,
    dead: AtomicBool,
    gone: AtomicBool,
    delay_ms: AtomicU64,
    connections: AtomicUsize,
    commands: Mutex<Vec<Document>>,
}

/// See the module. The server ends with the test process.
pub struct FakeMongo {
    port: u16,
    state: Arc<State>,
}

impl FakeMongo {
    /// `answer` gets each command but the handshake and `ping`. Without an answer of it the
    /// command is only acknowledged.
    pub fn start(answer: impl Fn(&Document) -> Option<Document> + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("its address").port();
        let state = Arc::new(State::default());
        let (served, answer): (_, Arc<Answer>) = (Arc::clone(&state), Arc::new(answer));
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (state, answer) = (Arc::clone(&served), Arc::clone(&answer));
                std::thread::spawn(move || {
                    state.connections.fetch_add(1, Ordering::SeqCst);
                    serve(stream, &state, &*answer);
                    state.connections.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Self { port, state }
    }

    /// Its URI, with `options` as the query.
    pub fn uri(&self, options: &str) -> String {
        format!("mongodb://127.0.0.1:{}/nextgcore?{options}", self.port)
    }

    /// Whether it takes commands and does not answer them. It goes on with the handshake,
    /// so the driver takes it for a server that works.
    pub fn be_silent(&self, silent: bool) {
        self.state.silent.store(silent, Ordering::SeqCst);
    }

    /// Answer nothing from now on, not even the handshake.
    pub fn be_dead(&self) {
        self.state.dead.store(true, Ordering::SeqCst);
    }

    /// End every connection at its next message, and each new one at once.
    pub fn go(&self, gone: bool) {
        self.state.gone.store(gone, Ordering::SeqCst);
    }

    /// Do each command from now on at once, and answer it after `delay`.
    pub fn answer_after(&self, delay: Duration) {
        let delay = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.state.delay_ms.store(delay, Ordering::SeqCst);
    }

    /// How many connections are open.
    pub fn connections(&self) -> usize {
        self.state.connections.load(Ordering::SeqCst)
    }

    /// The commands so far, those without an answer too.
    pub fn commands(&self) -> Vec<Document> {
        let commands = self.state.commands.lock();
        commands.unwrap_or_else(|e| e.into_inner()).clone()
    }
}

fn serve(mut stream: TcpStream, state: &State, answer: &Answer) -> Option<()> {
    loop {
        let mut header = [0; 16];
        stream.read_exact(&mut header).ok()?;
        if state.gone.load(Ordering::SeqCst) {
            return None;
        }
        let int = |at: usize| i32::from_le_bytes(header[at..at + 4].try_into().expect("4 octets"));
        let (length, id, opcode) = (int(0), int(4), int(12));
        let mut body = vec![0; usize::try_from(length).ok()?.checked_sub(16)?];
        stream.read_exact(&mut body).ok()?;
        if state.dead.load(Ordering::SeqCst) {
            continue;
        }
        let command = match opcode {
            // flags, collection name with its end, skip, return
            OP_QUERY => {
                let name = body.get(4..)?.iter().position(|b| *b == 0)?;
                document(body.get(4 + name + 1 + 8..)?)?
            }
            // flags, then the body section (kind 0) before any other
            OP_MSG => document(body.get(5..)?)?,
            _ => return None,
        };
        let name = command.keys().next()?.to_lowercase();
        let reply = if matches!(name.as_str(), "hello" | "ismaster") {
            doc! {
                "ok": 1, "ismaster": true, "isWritablePrimary": true, "minWireVersion": 0,
                "maxWireVersion": 17, "maxBsonObjectSize": 16_777_216,
                "maxMessageSizeBytes": 48_000_000, "maxWriteBatchSize": 100_000,
            }
        } else {
            let silent = state.silent.load(Ordering::SeqCst);
            let mut commands = state.commands.lock().unwrap_or_else(|e| e.into_inner());
            commands.push(command.clone());
            drop(commands);
            if silent {
                continue;
            }
            let answered = (name != "ping").then(|| answer(&command)).flatten();
            let delay = state.delay_ms.load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(delay));
            answered.unwrap_or_else(|| doc! { "ok": 1, "n": 1 })
        };
        let mut out = Vec::new();
        let opcode = if opcode == OP_QUERY {
            // flags, cursor, start, one document
            out.extend([0; 16]);
            out.extend(1_i32.to_le_bytes());
            OP_REPLY
        } else {
            out.extend([0; 5]);
            OP_MSG
        };
        reply.to_writer(&mut out).ok()?;
        let length = i32::try_from(out.len() + 16).ok()?;
        let header = [length, 0, id, opcode].map(i32::to_le_bytes).concat();
        stream.write_all(&[header, out].concat()).ok()?;
    }
}

fn document(octets: &[u8]) -> Option<Document> {
    Document::from_reader(octets).ok()
}
