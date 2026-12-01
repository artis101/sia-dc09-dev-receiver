//! The receiver: accepts DC-09 messages over TCP and UDP, explains them and
//! answers according to the configured reply mode.

use crate::decode::{self, Decoded, KeyRing, ReplyKind, Window, build_reply, show, show_bytes};
use crate::frame::{CR, Corrupt, LF};
use crate::json;
use crate::log::{Dir, Format, Output, clock};
use crate::net::{self, IpNet};
use crate::payload::Event;
use crate::stream::{Chunk, Deframer};
use crate::timestamp::{Timestamp, now_unix};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How the receiver answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMode {
    /// Always answer with this token (malformed frames still get DUH).
    Fixed(ReplyKind),
    /// Behave like a standard receiver: ACK good messages, NAK bad
    /// timestamps, DUH what cannot be processed, stay silent on CRC errors.
    Auto,
    /// Never answer (lets you watch the sender's retry behaviour).
    Silent,
}

/// Deliberate misbehaviour for testing senders.
#[derive(Debug, Clone, Copy, Default)]
pub struct Faults {
    /// Wait this long before replying.
    pub delay: Duration,
    /// Withhold every Nth reply (0 = never).
    pub drop_every: u64,
    /// Send replies with a broken CRC or length.
    pub corrupt: Corrupt,
}

/// Acceptance rules beyond protocol validity.
#[derive(Debug, Clone, Copy, Default)]
pub struct Policy {
    /// Reject messages that are not encrypted.
    pub require_encryption: bool,
    /// Reject accounts that have no `--account` key configured.
    pub known_accounts_only: bool,
}

/// Resource limits protecting the receiver from misbehaving peers.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Close a TCP connection after this much silence (zero = never).
    pub idle: Duration,
    /// A started frame must complete within this time.
    pub frame_timeout: Duration,
    /// Give up on a peer that does not read our reply.
    pub write_timeout: Duration,
    /// Maximum concurrently running `--exec` hooks.
    pub max_hooks: usize,
    /// Drop a TCP connection after this many consecutive frames/garbage
    /// chunks that were not accepted.
    pub max_bad_frames: u32,
    /// Log at most this many rejected messages per second in full; the rest
    /// are only counted. `None` logs everything (best for debugging, but an
    /// unauthenticated peer can then grow the log as fast as it can send).
    pub reject_log_rate: Option<u32>,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_connections: 64,
            max_connections_per_ip: 8,
            idle: Duration::from_secs(60),
            frame_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(10),
            max_hooks: 4,
            max_bad_frames: 64,
            reject_log_rate: None,
        }
    }
}

pub struct Config {
    pub reply: ReplyMode,
    pub keys: KeyRing,
    pub window: Window,
    /// Check message timestamps against the local clock.
    pub check_time: bool,
    pub faults: Faults,
    pub policy: Policy,
    pub limits: Limits,
    /// Only these peers may talk to the receiver (empty = anyone).
    pub allow: Vec<IpNet>,
    /// Warn when a known account has been silent for this long.
    pub supervision: Option<Duration>,
    /// Program run for every accepted message.
    pub exec: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            reply: ReplyMode::Fixed(ReplyKind::Ack),
            keys: KeyRing::default(),
            window: Window::default(),
            check_time: true,
            faults: Faults::default(),
            policy: Policy::default(),
            limits: Limits::default(),
            allow: Vec::new(),
            supervision: None,
            exec: None,
        }
    }
}

/// How many distinct accounts / recent frames are tracked. Bounded so that
/// a peer inventing account numbers cannot grow memory without limit.
const MAX_TRACKED_ACCOUNTS: usize = 1024;
const MAX_RECENT_FRAMES: usize = 256;
const MAX_ACCEPTED_FRAMES: usize = 2048;
/// Frames are remembered for duplicate detection this long.
const RECENT_TTL: Duration = Duration::from_secs(120);

struct AccountState {
    last_seen: Instant,
    alerted: bool,
}

#[derive(Default)]
struct State {
    accounts: HashMap<String, AccountState>,
    recent: VecDeque<(Instant, Vec<u8>)>,
    accepted: VecDeque<(Instant, Vec<u8>)>,
    per_ip: HashMap<IpAddr, usize>,
    /// (second, rejects logged in that second, rejects not logged since)
    reject_budget: (i64, u32, u64),
}

/// Outcome of processing one frame.
pub struct Handled {
    /// Reply frame to send, if any.
    pub reply: Option<Vec<u8>>,
    /// The message passed every check and was acknowledged.
    pub accepted: bool,
    pub duplicate: bool,
}

pub struct Receiver {
    pub cfg: Config,
    pub out: Output,
    state: Mutex<State>,
    connections: AtomicUsize,
    replies: AtomicU64,
    hooks: Arc<AtomicUsize>,
    reject_log: Throttle,
}

/// Releases a connection slot (global and per-IP) when dropped.
pub struct Slot {
    rx: Arc<Receiver>,
    ip: IpAddr,
}

/// Lets at most one message per second through; counts the rest. Keeps a
/// flood of rejected connections from flooding the log as well.
#[derive(Default)]
struct Throttle {
    last: AtomicU64,
    suppressed: AtomicU64,
}

impl Throttle {
    /// `Some(n)` if a message may be logged now; `n` = messages dropped since.
    fn pass(&self) -> Option<u64> {
        let now = now_unix() as u64;
        if self.last.swap(now, Ordering::SeqCst) == now {
            self.suppressed.fetch_add(1, Ordering::SeqCst);
            None
        } else {
            Some(self.suppressed.swap(0, Ordering::SeqCst))
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.rx.connections.fetch_sub(1, Ordering::SeqCst);
        let mut state = self.rx.lock();
        if let Some(n) = state.per_ip.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                state.per_ip.remove(&self.ip);
            }
        }
    }
}

fn truncated(s: String, max: usize) -> String {
    if s.chars().count() > max {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}… ({} chars)", s.chars().count())
    } else {
        s
    }
}

impl Receiver {
    pub fn new(cfg: Config, out: Output) -> Receiver {
        Receiver {
            cfg,
            out,
            state: Mutex::new(State::default()),
            connections: AtomicUsize::new(0),
            replies: AtomicU64::new(0),
            hooks: Arc::new(AtomicUsize::new(0)),
            reject_log: Throttle::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log_rejection(&self, what: &str) {
        if let Some(suppressed) = self.reject_log.pass() {
            let more = if suppressed > 0 {
                format!(" ({suppressed} similar message(s) suppressed)")
            } else {
                String::new()
            };
            self.out.status(&format!("{what}{more}"));
        }
    }

    /// Reserve a connection slot for `ip`, enforcing global and per-address limits.
    pub fn acquire(self: &Arc<Self>, ip: IpAddr) -> Result<Slot, &'static str> {
        let limits = &self.cfg.limits;
        let mut state = self.lock();
        if self.connections.load(Ordering::SeqCst) >= limits.max_connections {
            return Err("connection limit reached");
        }
        let n = state.per_ip.entry(ip).or_insert(0);
        if *n >= limits.max_connections_per_ip {
            return Err("per-address connection limit reached");
        }
        *n += 1;
        self.connections.fetch_add(1, Ordering::SeqCst);
        Ok(Slot {
            rx: Arc::clone(self),
            ip,
        })
    }

    /// May a rejected message be logged in full right now? Returns the
    /// number of rejects that went unlogged since the last one that was.
    fn reject_log_allowed(&self) -> Option<u64> {
        let Some(rate) = self.cfg.limits.reject_log_rate else {
            return Some(0);
        };
        let now = now_unix();
        let mut state = self.lock();
        let budget = &mut state.reject_budget;
        if budget.0 != now {
            budget.0 = now;
            budget.1 = 0;
        }
        if budget.1 < rate {
            budget.1 += 1;
            Some(std::mem::take(&mut budget.2))
        } else {
            budget.2 += 1;
            None
        }
    }

    /// How long frames are remembered: at least as long as a replayed
    /// message could still pass the timestamp check.
    fn memory(&self) -> Duration {
        let window = (self.cfg.window.past + self.cfg.window.future + 10).max(0) as u64;
        RECENT_TTL.max(Duration::from_secs(window))
    }

    /// Was this exact frame already seen recently (a retransmission — or a
    /// replay)?
    fn seen_recently(&self, raw: &[u8]) -> bool {
        let now = Instant::now();
        let ttl = self.memory();
        let mut state = self.lock();
        let state = &mut *state;
        for list in [&mut state.recent, &mut state.accepted] {
            while list
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) > ttl)
            {
                list.pop_front();
            }
        }
        state
            .recent
            .iter()
            .chain(&state.accepted)
            .any(|(_, f)| f == raw)
    }

    /// Remember a frame. Accepted frames live in their own, larger list so
    /// that a peer cannot push a genuine message out of memory with a burst
    /// of junk and then replay it.
    fn remember(&self, raw: &[u8], accepted: bool) {
        let mut state = self.lock();
        let (list, cap) = if accepted {
            (&mut state.accepted, MAX_ACCEPTED_FRAMES)
        } else {
            (&mut state.recent, MAX_RECENT_FRAMES)
        };
        if list.len() >= cap {
            list.pop_front();
        }
        list.push_back((Instant::now(), raw.to_vec()));
    }

    fn note_account(&self, account: &str) {
        let mut state = self.lock();
        if state.accounts.len() >= MAX_TRACKED_ACCOUNTS && !state.accounts.contains_key(account) {
            return;
        }
        let recovered = state
            .accounts
            .insert(
                account.to_string(),
                AccountState {
                    last_seen: Instant::now(),
                    alerted: false,
                },
            )
            .is_some_and(|old| old.alerted);
        drop(state);
        if recovered {
            self.out.status(&format!(
                "supervision restored: account {} is reporting again",
                show(account)
            ));
        }
    }

    /// Check for accounts that have gone quiet; returns how many were newly flagged.
    pub fn check_supervision(&self) -> usize {
        let Some(limit) = self.cfg.supervision else {
            return 0;
        };
        let mut late = Vec::new();
        {
            let mut state = self.lock();
            for (acct, st) in state.accounts.iter_mut() {
                let quiet = st.last_seen.elapsed();
                if !st.alerted && quiet > limit {
                    st.alerted = true;
                    late.push((acct.clone(), quiet));
                }
            }
        }
        for (acct, quiet) in &late {
            self.out.status(&format!(
                "SUPERVISION FAILURE: nothing received from account {} for {} s (limit {} s)",
                show(acct),
                quiet.as_secs(),
                limit.as_secs()
            ));
        }
        late.len()
    }

    /// Policy violations for a decoded message (empty = acceptable).
    fn policy_violation(&self, d: &Decoded) -> Option<String> {
        let policy = &self.cfg.policy;
        if policy.require_encryption && !d.frame.encrypted {
            return Some("unencrypted message rejected (--require-encryption)".into());
        }
        if policy.known_accounts_only {
            let known = d.account().is_some_and(|a| {
                self.cfg
                    .keys
                    .accounts
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case(a))
            });
            if !known {
                return Some(
                    "message from an account that is not configured (--known-accounts-only)".into(),
                );
            }
            // The account in the clear header selects the key; the one
            // inside the (authenticated-by-encryption) data must agree.
            if d.diags.iter().any(|x| x.code == "account-mismatch") {
                return Some(
                    "header account does not match the account inside the data block".into(),
                );
            }
        }
        None
    }

    /// Process the bytes of one frame (between LF and CR).
    /// `datagram` selects UDP rules: never answer anything that is not a
    /// well-formed frame, so the receiver cannot be used to reflect traffic
    /// at a spoofed source address.
    pub fn handle_frame(&self, raw: &[u8], transport: &str, peer: &str, datagram: bool) -> Handled {
        let mut wire = Vec::with_capacity(raw.len() + 2);
        wire.push(LF);
        wire.extend_from_slice(raw);
        wire.push(CR);
        self.out.capture(Dir::Rx, transport, peer, &wire);

        let now = Timestamp::now();
        let check = self.cfg.check_time.then(now_unix);
        let decoded = decode::decode(raw, &self.cfg.keys, check, self.cfg.window);
        let duplicate = self.seen_recently(raw);

        let mut notes: Vec<String> = Vec::new();
        if duplicate {
            notes.push("duplicate of a frame received in the last 2 minutes (sender retransmission, or a replay)".into());
        }

        let (kind, accepted, key) = match &decoded {
            Err(_) => {
                let kind = match self.cfg.reply {
                    ReplyMode::Fixed(_) if !datagram => Some(ReplyKind::Duh),
                    _ => None,
                };
                (kind, false, None)
            }
            Ok(d) => {
                let violation = self.policy_violation(d);
                let standard = match &violation {
                    Some(_) if d.frame.crc_ok && d.frame.len_ok => Some(ReplyKind::Duh),
                    Some(_) => None,
                    None => decode::standard_reply(d),
                };
                if let Some(v) = &violation {
                    notes.push(format!("POLICY: {v}"));
                }
                let intact = d.frame.crc_ok && d.frame.len_ok;
                let kind = match self.cfg.reply {
                    ReplyMode::Auto => standard,
                    ReplyMode::Silent => None,
                    ReplyMode::Fixed(_) if !intact => (!datagram).then_some(ReplyKind::Duh),
                    ReplyMode::Fixed(_) if violation.is_some() => Some(ReplyKind::Duh),
                    ReplyMode::Fixed(k) => Some(k),
                };
                let accepted = standard == Some(ReplyKind::Ack) && !d.frame.is_reply();
                let key = d.decryption.as_ref().map(|x| x.key.bytes.clone());
                (kind, accepted, key)
            }
        };

        if !duplicate {
            self.remember(raw, accepted);
        }
        if accepted {
            if let Ok(d) = &decoded {
                if let Some(acct) = d.account() {
                    self.note_account(acct);
                }
            }
        }

        // Fault injection.
        let mut withheld = false;
        let reply = kind.and_then(|kind| {
            let n = self.replies.fetch_add(1, Ordering::SeqCst) + 1;
            let faults = &self.cfg.faults;
            if faults.drop_every > 0 && n % faults.drop_every == 0 {
                withheld = true;
                return None;
            }
            Some(build_reply(
                kind,
                decoded.as_ref().ok().map(|d| &d.frame),
                key.as_deref(),
                now,
                faults.corrupt,
            ))
        });
        if withheld {
            notes.push("reply withheld (--drop-every fault injection)".into());
        }

        // Accepted messages are always logged; rejected ones may be rate limited.
        let loggable = if accepted {
            Some(0)
        } else {
            self.reject_log_allowed()
        };
        if let Some(unlogged) = loggable {
            if unlogged > 0 {
                notes.push(format!(
                    "{unlogged} earlier rejected message(s) were not logged (rate limit)"
                ));
            }
            self.report(
                raw,
                transport,
                peer,
                &decoded,
                kind.filter(|_| reply.is_some()),
                key.is_some(),
                accepted,
                duplicate,
                &notes,
            );
        }

        if accepted && !duplicate {
            if let (Some(program), Ok(d)) = (&self.cfg.exec, &decoded) {
                self.run_hook(program, d, peer);
            }
        }
        if let Some(reply) = &reply {
            self.out.capture(Dir::Tx, transport, peer, reply);
        }
        Handled {
            reply,
            accepted,
            duplicate,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &self,
        raw: &[u8],
        transport: &str,
        peer: &str,
        decoded: &Result<Decoded, crate::frame::FrameError>,
        reply: Option<ReplyKind>,
        reply_encrypted: bool,
        accepted: bool,
        duplicate: bool,
        notes: &[String],
    ) {
        match self.out.format {
            Format::Text => {
                let mut block = String::new();
                match decoded {
                    Ok(d) => {
                        block.push_str(&format!(
                            "{} >> {transport} {peer} {}\n",
                            clock(),
                            d.headline()
                        ));
                        if self.out.verbose {
                            block.push_str(&format!("     Raw       : {}\n", show_bytes(raw)));
                        }
                        block.push_str(&d.render_text("     ", self.out.verbose));
                    }
                    Err(e) => {
                        block.push_str(&format!(
                            "{} >> {transport} {peer} UNPARSEABLE FRAME: {e}\n",
                            clock()
                        ));
                        block.push_str(&format!(
                            "     Raw       : {}\n",
                            truncated(show_bytes(raw), 300)
                        ));
                    }
                }
                for n in notes {
                    block.push_str(&format!("     ! {n}\n"));
                }
                match reply {
                    Some(k) => block.push_str(&format!(
                        "{} << {}{}\n",
                        clock(),
                        k.token(),
                        if reply_encrypted && k != ReplyKind::Nak {
                            " (encrypted)"
                        } else {
                            ""
                        }
                    )),
                    None => block.push_str(&format!("{} << (no reply)\n", clock())),
                }
                self.out.text(&block);
            }
            Format::Json => {
                let mut o = json::Object::new()
                    .str("time", &Timestamp::now().iso())
                    .str("event", "message")
                    .str("transport", transport)
                    .str("peer", peer)
                    .str("hex", &hex::encode_upper(raw));
                o = match decoded {
                    Ok(d) => o.raw("message", &d.to_json()),
                    Err(e) => o.str("error", &e.to_string()),
                };
                let line = o
                    .opt_str("reply", reply.map(ReplyKind::token))
                    .bool("accepted", accepted)
                    .bool("duplicate", duplicate)
                    .raw("notes", &json::array(notes.iter().map(|n| json::string(n))))
                    .finish();
                self.out.json(&line);
            }
        }
    }

    /// Run the user's hook program. It is executed directly (no shell), with
    /// event details in environment variables and the JSON description on
    /// stdin, so nothing a sender transmits is ever interpreted as a command.
    fn run_hook(&self, program: &PathBuf, d: &Decoded, peer: &str) {
        if self.hooks.fetch_add(1, Ordering::SeqCst) >= self.cfg.limits.max_hooks {
            self.hooks.fetch_sub(1, Ordering::SeqCst);
            self.out
                .status("exec hook skipped: too many hooks still running");
            return;
        }
        let (code, zone) = match d.payload.as_ref().map(|p| &p.event) {
            Some(Event::Sia(s)) => s
                .events
                .first()
                .map(|e| (e.code.clone(), e.address.clone()))
                .unwrap_or_default(),
            Some(Event::Cid(c)) => (format!("{}{}", c.qualifier, c.event), c.zone.clone()),
            _ => Default::default(),
        };
        let mut cmd = Command::new(program);
        cmd.env("SIA_ID", show(&d.frame.id))
            .env("SIA_ACCOUNT", show(d.account().unwrap_or("")))
            .env("SIA_SEQ", show(&d.frame.seq))
            .env("SIA_CODE", show(&code))
            .env("SIA_ZONE", show(&zone))
            .env("SIA_SUMMARY", d.event_summary())
            .env("SIA_ENCRYPTED", if d.frame.encrypted { "1" } else { "0" })
            .env("SIA_PEER", peer)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let hooks = Arc::clone(&self.hooks);
        match cmd.spawn() {
            Ok(mut child) => {
                let json = d.to_json();
                let spawned = std::thread::Builder::new().spawn(move || {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = writeln!(stdin, "{json}");
                    }
                    let _ = child.wait();
                    hooks.fetch_sub(1, Ordering::SeqCst);
                });
                if spawned.is_err() {
                    self.hooks.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(e) => {
                self.hooks.fetch_sub(1, Ordering::SeqCst);
                self.out.status(&format!("exec hook failed to start: {e}"));
            }
        }
    }

    fn report_garbage(&self, transport: &str, peer: &str, bytes: &[u8]) {
        if self.reject_log_allowed().is_none() {
            return;
        }
        match self.out.format {
            Format::Text => self.out.text(&format!(
                "{} !! {transport} {peer} {} byte(s) outside any LF…CR frame: {}\n",
                clock(),
                bytes.len(),
                truncated(show_bytes(bytes), 120)
            )),
            Format::Json => self.out.json(
                &json::Object::new()
                    .str("time", &Timestamp::now().iso())
                    .str("event", "garbage")
                    .str("transport", transport)
                    .str("peer", peer)
                    .num("bytes", bytes.len() as i64)
                    .str("hex", &hex::encode_upper(&bytes[..bytes.len().min(256)]))
                    .finish(),
            ),
        }
    }

    fn send_reply(
        &self,
        reply: &[u8],
        mut write: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if !self.cfg.faults.delay.is_zero() {
            std::thread::sleep(self.cfg.faults.delay);
        }
        write(reply)
    }

    /// Serve one TCP connection until it closes, idles out or misbehaves.
    pub fn serve_tcp(&self, mut stream: TcpStream) {
        let peer_addr = stream.peer_addr().ok();
        let peer = peer_addr.map_or_else(|| "unknown".to_string(), |a| a.to_string());
        let limits = self.cfg.limits;
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(limits.write_timeout));
        // Wake up regularly so idle and partial-frame deadlines are enforced
        // even against a peer that trickles one byte at a time.
        let tick = Duration::from_secs(1);
        let _ = stream.set_read_timeout(Some(tick));

        self.out.status(&format!("+ tcp connection from {peer}"));
        let mut deframer = Deframer::new();
        let mut buf = [0u8; 4096];
        let mut last_activity = Instant::now();
        let mut partial_since: Option<Instant> = None;
        let mut bad_streak = 0u32;
        let reason = loop {
            match stream.read(&mut buf) {
                Ok(0) => break "closed by peer".to_string(),
                Ok(n) => {
                    last_activity = Instant::now();
                    deframer.push(&buf[..n]);
                    let mut failed = None;
                    while let Some(chunk) = deframer.next_chunk() {
                        match chunk {
                            Chunk::Garbage(bytes) => {
                                bad_streak += 1;
                                self.report_garbage("tcp", &peer, &bytes);
                            }
                            Chunk::Frame(raw) => {
                                let handled = self.handle_frame(&raw, "tcp", &peer, false);
                                bad_streak = if handled.accepted { 0 } else { bad_streak + 1 };
                                if let Some(reply) = handled.reply {
                                    if let Err(e) = self.send_reply(&reply, |b| stream.write_all(b))
                                    {
                                        failed = Some(format!("write failed: {e}"));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(f) = failed {
                        break f;
                    }
                    if bad_streak > limits.max_bad_frames {
                        break format!("{bad_streak} consecutive invalid frames");
                    }
                    partial_since = match (deframer.buffered(), partial_since) {
                        (0, _) => None,
                        (_, Some(t)) => Some(t),
                        (_, None) => Some(Instant::now()),
                    };
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break format!("socket error: {e}"),
            }
            if !limits.idle.is_zero() && last_activity.elapsed() >= limits.idle {
                break "idle timeout".to_string();
            }
            if partial_since.is_some_and(|t| t.elapsed() >= limits.frame_timeout) {
                break format!(
                    "incomplete frame not finished within {} s ({} bytes buffered)",
                    limits.frame_timeout.as_secs(),
                    deframer.buffered()
                );
            }
        };
        self.out
            .status(&format!("- tcp {peer} disconnected ({reason})"));
    }

    /// Accept TCP connections forever.
    pub fn run_tcp(self: &Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    self.out.status(&format!("accept error: {e}"));
                    // Avoid a hot loop if the process is out of descriptors.
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let Ok(addr) = stream.peer_addr() else {
                continue;
            };
            if !net::allowed(&self.cfg.allow, addr.ip()) {
                self.log_rejection(&format!(
                    "rejected tcp connection from {addr}: not in --allow list"
                ));
                continue;
            }
            // Reserve the slot before spawning so a connection flood cannot
            // create threads faster than the limit allows.
            let slot = match self.acquire(addr.ip()) {
                Ok(slot) => slot,
                Err(why) => {
                    self.log_rejection(&format!("rejected tcp connection from {addr}: {why}"));
                    continue;
                }
            };
            let rx = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("tcp-conn".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let _slot = slot;
                    rx.serve_tcp(stream)
                });
            if let Err(e) = spawned {
                self.log_rejection(&format!("could not start connection thread: {e}"));
            }
        }
    }

    /// Handle one UDP datagram; returns replies to send back.
    pub fn handle_datagram(&self, data: &[u8], peer: SocketAddr) -> Vec<Vec<u8>> {
        let peer = peer.to_string();
        let mut deframer = Deframer::new();
        deframer.push(data);
        let mut replies = Vec::new();
        let mut frames = 0;
        while let Some(chunk) = deframer.next_chunk() {
            match chunk {
                Chunk::Garbage(bytes) => self.report_garbage("udp", &peer, &bytes),
                Chunk::Frame(raw) => {
                    frames += 1;
                    replies.extend(self.handle_frame(&raw, "udp", &peer, true).reply);
                }
            }
        }
        if frames == 0 && deframer.buffered() > 0 {
            self.report_garbage("udp", &peer, data);
        }
        replies
    }

    /// Receive UDP datagrams forever.
    pub fn run_udp(&self, socket: UdpSocket) {
        let mut buf = vec![0u8; 8192];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf) {
                Ok(x) => x,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    self.out.status(&format!("udp receive error: {e}"));
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if !net::allowed(&self.cfg.allow, peer.ip()) {
                self.log_rejection(&format!(
                    "ignored udp datagram from {peer}: not in --allow list"
                ));
                continue;
            }
            for reply in self.handle_datagram(&buf[..n], peer) {
                let _ = self.send_reply(&reply, |b| socket.send_to(b, peer).map(|_| ()));
            }
        }
    }

    /// Run the supervision watchdog forever (no-op if not configured).
    pub fn run_watchdog(&self) {
        let Some(limit) = self.cfg.supervision else {
            return;
        };
        let tick = (limit / 4).clamp(Duration::from_millis(250), Duration::from_secs(5));
        loop {
            std::thread::sleep(tick);
            self.check_supervision();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto;
    use crate::frame::{self, Data, Encryption, Message, wrap};
    use crate::log::testing::output;

    const KEY: &str = "AAAAAAAAAAAAAAAA";

    fn receiver(cfg: Config) -> (Receiver, crate::log::testing::Buffer) {
        let (out, buf) = output(Format::Text);
        (Receiver::new(cfg, out), buf)
    }

    fn receiver_arc(cfg: Config) -> (Arc<Receiver>, crate::log::testing::Buffer) {
        let (rx, buf) = receiver(cfg);
        (Arc::new(rx), buf)
    }

    fn inner(frame: &[u8]) -> &[u8] {
        &frame[1..frame.len() - 1]
    }

    fn reply_text(h: &Handled) -> String {
        frame::latin1(&inner(h.reply.as_ref().expect("a reply"))[8..])
    }

    fn event(account: &str, seq: &str, encrypt: bool, ts_offset: i64) -> Vec<u8> {
        let msg = Message {
            id: "SIA-DCS".into(),
            seq: seq.into(),
            receiver: None,
            prefix: Some("0".into()),
            account: Some(account.into()),
            data: Data {
                body: format!("#{account}|Nri1/BA1001"),
                xdata: vec![],
                timestamp: Some(Timestamp::from_unix(now_unix() + ts_offset).to_string()),
            },
        };
        let enc = Encryption {
            key: KEY.as_bytes(),
            pad: None,
        };
        msg.encode(encrypt.then_some(&enc), Corrupt::None)
    }

    fn strict_config() -> Config {
        Config {
            reply: ReplyMode::Auto,
            keys: KeyRing {
                accounts: vec![("1234".into(), crypto::parse_key(KEY).unwrap())],
                standard_only: true,
                ..KeyRing::default()
            },
            policy: Policy {
                require_encryption: true,
                known_accounts_only: true,
            },
            ..Config::default()
        }
    }

    #[test]
    fn default_mode_acks_and_logs_event() {
        let (rx, log) = receiver(Config::default());
        let h = rx.handle_frame(
            inner(&event("1234", "0001", false, 0)),
            "tcp",
            "peer",
            false,
        );
        assert_eq!(reply_text(&h), r#""ACK"0001L0#1234[]"#);
        assert!(h.accepted && !h.duplicate);
        let text = log.contents();
        assert!(text.contains("BA 1001 Burglary Alarm"), "{text}");
        assert!(text.contains("<< ACK"), "{text}");
    }

    #[test]
    fn fixed_mode_answers_duh_to_malformed_frames_on_tcp_only() {
        let (rx, _) = receiver(Config::default());
        let bad = wrap(br#""SIA-DCS"0003L0#1234[#1234|NBA1]"#, Corrupt::Crc);
        assert_eq!(
            reply_text(&rx.handle_frame(inner(&bad), "tcp", "p", false)),
            r#""DUH"0003L0#1234[]"#
        );
        assert_eq!(
            reply_text(&rx.handle_frame(b"junk", "tcp", "p", false)),
            r#""DUH"0000L0[]"#
        );
        // UDP: nothing that fails validation is ever answered (anti-reflection).
        assert!(
            rx.handle_frame(inner(&bad), "udp", "p", true)
                .reply
                .is_none()
        );
        assert!(rx.handle_frame(b"junk", "udp", "p", true).reply.is_none());
    }

    #[test]
    fn auto_mode_follows_the_standard() {
        let (rx, _) = receiver(Config {
            reply: ReplyMode::Auto,
            keys: KeyRing {
                keys: vec![crypto::parse_key(KEY).unwrap()],
                ..KeyRing::default()
            },
            ..Config::default()
        });
        let h = rx.handle_frame(inner(&event("1234", "0001", true, 0)), "tcp", "p", false);
        let reply = h.reply.unwrap();
        let d = decode::decode(
            inner(&reply),
            &rx.cfg.keys,
            Some(now_unix()),
            Window::default(),
        )
        .unwrap();
        assert!(d.frame.encrypted && d.frame.id == "ACK" && d.timestamp_ok == Some(true));
        assert_eq!(d.frame.seq, "0001");

        // Stale timestamp -> NAK with the fixed header.
        let h = rx.handle_frame(
            inner(&event("1234", "0002", true, -3600)),
            "tcp",
            "p",
            false,
        );
        assert!(reply_text(&h).starts_with(r#""NAK"0000R0L0A0[]_"#));
        assert!(!h.accepted);

        // CRC error -> silence; unparseable -> silence.
        let bad = wrap(br#""SIA-DCS"0003L0#1234[#1234|NBA1]"#, Corrupt::Crc);
        assert!(
            rx.handle_frame(inner(&bad), "tcp", "p", false)
                .reply
                .is_none()
        );
        assert!(rx.handle_frame(b"junk", "tcp", "p", false).reply.is_none());
    }

    #[test]
    fn strict_policy_rejects_plaintext_unknown_and_forged_accounts() {
        let (rx, log) = receiver(strict_config());
        let ok = rx.handle_frame(inner(&event("1234", "0001", true, 0)), "tcp", "p", false);
        assert!(ok.accepted);

        let plain = rx.handle_frame(inner(&event("1234", "0002", false, 0)), "tcp", "p", false);
        assert!(!plain.accepted);
        assert!(reply_text(&plain).starts_with(r#""DUH"0002"#));

        let unknown = rx.handle_frame(inner(&event("9999", "0003", true, 0)), "tcp", "p", false);
        assert!(!unknown.accepted);

        // Header says 1234 (selects the key) but the encrypted body claims 5678.
        let forged = Message {
            id: "SIA-DCS".into(),
            seq: "0004".into(),
            receiver: None,
            prefix: Some("0".into()),
            account: Some("1234".into()),
            data: Data {
                body: "#5678|Nri1/BA1001".into(),
                xdata: vec![],
                timestamp: Some(Timestamp::now().to_string()),
            },
        }
        .encode(
            Some(&Encryption {
                key: KEY.as_bytes(),
                pad: None,
            }),
            Corrupt::None,
        );
        assert!(!rx.handle_frame(inner(&forged), "tcp", "p", false).accepted);
        assert!(log.contents().contains("POLICY"));
    }

    #[test]
    fn duplicates_are_flagged() {
        let (rx, log) = receiver(Config::default());
        let f = event("1234", "0001", false, 0);
        assert!(!rx.handle_frame(inner(&f), "tcp", "p", false).duplicate);
        assert!(rx.handle_frame(inner(&f), "tcp", "p", false).duplicate);
        assert!(log.contents().contains("duplicate"));
    }

    #[test]
    fn junk_flood_cannot_evict_an_accepted_frame_for_replay() {
        let (rx, _) = receiver(strict_config());
        let genuine = event("1234", "0001", true, 0);
        assert!(rx.handle_frame(inner(&genuine), "tcp", "p", false).accepted);
        for i in 0..(MAX_RECENT_FRAMES * 3) {
            let junk = wrap(
                format!("\"NULL\"0001L0#{i:06X}[]").as_bytes(),
                Corrupt::None,
            );
            rx.handle_frame(inner(&junk), "udp", "attacker", true);
        }
        let replayed = rx.handle_frame(inner(&genuine), "tcp", "attacker", false);
        assert!(replayed.duplicate, "replay must still be recognised");
    }

    #[test]
    fn fault_injection_drops_and_corrupts() {
        let (rx, _) = receiver(Config {
            faults: Faults {
                drop_every: 2,
                corrupt: Corrupt::Crc,
                ..Faults::default()
            },
            ..Config::default()
        });
        let first = rx.handle_frame(inner(&event("1234", "0001", false, 0)), "tcp", "p", false);
        let reply = first.reply.unwrap();
        assert!(!frame::parse_frame(inner(&reply)).unwrap().crc_ok);
        let second = rx.handle_frame(inner(&event("1234", "0002", false, 0)), "tcp", "p", false);
        assert!(second.reply.is_none());
    }

    #[test]
    fn rejected_message_logging_can_be_rate_limited() {
        let mut cfg = strict_config();
        cfg.limits.reject_log_rate = Some(3);
        let (rx, log) = receiver(cfg);
        for i in 0..500 {
            let f = event("1234", &format!("{:04}", i), false, 0);
            rx.handle_frame(inner(&f), "udp", "p", true);
        }
        let logged = log.contents().matches(">> udp").count();
        // 3 per second; allow for the loop straddling a couple of seconds.
        assert!(
            (3..=12).contains(&logged),
            "{logged} rejected messages logged"
        );
    }

    #[test]
    fn tcp_connection_dropped_after_too_many_invalid_frames() {
        let (out, log) = output(Format::Text);
        let rx = Arc::new(Receiver::new(
            Config {
                limits: Limits {
                    max_bad_frames: 5,
                    ..Limits::default()
                },
                ..Config::default()
            },
            out,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::clone(&rx);
        std::thread::spawn(move || server.run_tcp(listener));
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(&b"\nbogus\r".repeat(50)).unwrap();
        let mut sink = Vec::new();
        let _ = c.read_to_end(&mut sink);
        for _ in 0..100 {
            if log.contents().contains("consecutive invalid frames") {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("connection was not dropped: {}", log.contents());
    }

    #[test]
    fn tracking_tables_are_bounded() {
        let (rx, _) = receiver(Config::default());
        for i in 0..(MAX_TRACKED_ACCOUNTS + 50) {
            let f = wrap(
                format!("\"NULL\"0001L0#{i:06X}[]").as_bytes(),
                Corrupt::None,
            );
            rx.handle_frame(inner(&f), "udp", "p", true);
        }
        let state = rx.lock();
        assert_eq!(state.accounts.len(), MAX_TRACKED_ACCOUNTS);
        assert!(state.recent.len() <= MAX_RECENT_FRAMES);
    }

    #[test]
    fn supervision_watchdog_flags_and_recovers() {
        let (rx, log) = receiver(Config {
            supervision: Some(Duration::from_millis(30)),
            ..Config::default()
        });
        let f = wrap(br#""NULL"0001L0#1234[]"#, Corrupt::None);
        rx.handle_frame(inner(&f), "tcp", "p", false);
        assert_eq!(rx.check_supervision(), 0);
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(rx.check_supervision(), 1);
        assert_eq!(rx.check_supervision(), 0, "alert only once");
        let f = wrap(br#""NULL"0002L0#1234[]"#, Corrupt::None);
        rx.handle_frame(inner(&f), "tcp", "p", false);
        let text = log.contents();
        assert!(
            text.contains("SUPERVISION FAILURE") && text.contains("supervision restored"),
            "{text}"
        );
    }

    #[test]
    fn connection_limits_are_enforced_per_ip_and_globally() {
        let (rx, _) = receiver_arc(Config {
            limits: Limits {
                max_connections: 3,
                max_connections_per_ip: 2,
                ..Limits::default()
            },
            ..Config::default()
        });
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let s1 = rx.acquire(a).unwrap();
        let _s2 = rx.acquire(a).unwrap();
        assert!(rx.acquire(a).is_err());
        let _s3 = rx.acquire(b).unwrap();
        assert!(rx.acquire(b).is_err(), "global limit");
        drop(s1);
        assert!(rx.acquire(b).is_ok());
        assert_eq!(rx.connections.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn tcp_end_to_end_with_garbage_and_slow_frame_timeout() {
        let (out, log) = output(Format::Text);
        let rx = Arc::new(Receiver::new(
            Config {
                limits: Limits {
                    frame_timeout: Duration::from_millis(300),
                    ..Limits::default()
                },
                ..Config::default()
            },
            out,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Arc::clone(&rx);
        std::thread::spawn(move || server.run_tcp(listener));

        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut payload = b"noise".to_vec();
        payload.extend(event("1234", "0009", false, 0));
        c.write_all(&payload).unwrap();
        let mut buf = [0u8; 256];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(frame::latin1(&buf[9..n - 1]), r#""ACK"0009L0#1234[]"#);

        // Start a frame and never finish it: the server must hang up.
        c.write_all(b"\n1234").unwrap();
        let n = c.read(&mut buf).unwrap();
        assert_eq!(n, 0, "server should close the connection");
        let text = log.contents();
        assert!(text.contains("outside any"), "{text}");
        assert!(text.contains("incomplete frame"), "{text}");
    }

    #[test]
    fn udp_datagram_roundtrip() {
        let (rx, _) = receiver(Config::default());
        let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let replies = rx.handle_datagram(&event("1234", "0005", false, 0), peer);
        assert_eq!(replies.len(), 1);
        assert!(rx.handle_datagram(b"no frame here", peer).is_empty());
    }
}
