//! `console`: an interactive terminal UI showing what the monitoring station
//! receives, how it answers, and what someone on the network path could
//! read. Either you play the alarm panel (panel mode), or a real panel
//! reports to the console (station mode, `--listen`).

mod engine;
mod ui;

use crossterm::event::{self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use engine::{Done, Job, Station, StationFault, StationMode};
use ratatui::Terminal;
use ratatui::backend::{Backend, CrosstermBackend};
use sia_dc09::client::check_reply;
use sia_dc09::crypto::Key;
use sia_dc09::decode::{self, Decoded, KeyRing, ReplyKind, Window};
use sia_dc09::frame::{Corrupt, Data, Diag, Encryption, FrameError, Message};
use sia_dc09::payload::Event;
use sia_dc09::server::Observed;
use sia_dc09::timestamp::{Timestamp, now_unix};
use std::collections::VecDeque;
use std::sync::mpsc::{Receiver as Rx, Sender as Tx};
use std::time::{Duration, Instant};

/// Everything the console needs from the command line.
pub struct Settings {
    /// Receiver to talk to; `None` starts the built-in station.
    pub target: Option<String>,
    pub udp: bool,
    pub account: String,
    pub prefix: String,
    pub receiver: Option<String>,
    pub keys: KeyRing,
    pub timeout: Duration,
    pub station_mode: String,
    pub heartbeat: Option<Duration>,
    pub cid: bool,
    /// Station mode: listen here for a real panel instead of playing one.
    pub listen: Option<String>,
}

/// One button on the panel keypad.
pub struct Preset {
    pub label: &'static str,
    pub sia: &'static str,
    /// Contact ID qualifier + event, e.g. "1130".
    pub cid: &'static str,
    /// Address is a user number rather than a zone.
    pub user: bool,
}

const fn p(label: &'static str, sia: &'static str, cid: &'static str, user: bool) -> Preset {
    Preset {
        label,
        sia,
        cid,
        user,
    }
}

pub const PRESETS: &[Preset] = &[
    p("Burglary", "BA", "1130", false),
    p("Fire", "FA", "1110", false),
    p("Panic", "PA", "1120", false),
    p("Medical", "MA", "1100", false),
    p("Duress", "HA", "1121", true),
    p("Tamper", "TA", "1137", false),
    p("Arm (close)", "CL", "3401", true),
    p("Disarm (open)", "OP", "1401", true),
    p("AC power loss", "AT", "1301", false),
    p("AC restored", "AR", "3301", false),
    p("Low battery", "YT", "1302", false),
    p("Burglary restore", "BR", "3130", false),
    p("Fire restore", "FR", "3110", false),
    p("Test report", "RP", "1602", false),
    p("Heartbeat", "", "", false),
];

/// Index of the heartbeat preset.
const HEARTBEAT: usize = PRESETS.len() - 1;

/// Deliberate panel misbehaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    BadCrc,
    BadLength,
    ClockLocal,
    ClockAhead,
    NoTimestamp,
}

impl Fault {
    const ALL: [Fault; 6] = [
        Fault::None,
        Fault::BadCrc,
        Fault::BadLength,
        Fault::ClockLocal,
        Fault::ClockAhead,
        Fault::NoTimestamp,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Fault::None => "none",
            Fault::BadCrc => "bad CRC",
            Fault::BadLength => "bad length",
            Fault::ClockLocal => "clock -1h (local time)",
            Fault::ClockAhead => "clock +5m",
            Fault::NoTimestamp => "no timestamp",
        }
    }

    fn next(self) -> Fault {
        let i = Fault::ALL.iter().position(|f| *f == self).unwrap_or(0);
        Fault::ALL[(i + 1) % Fault::ALL.len()]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Alarm,
    Trouble,
    Restore,
    OpenClose,
    Test,
    /// Contact ID qualifier 6: a condition reported before, still present.
    Status,
    Info,
    Supervision,
    Unknown,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::Alarm => "ALARM",
            Category::Trouble => "TROUBLE",
            Category::Restore => "RESTORE",
            Category::OpenClose => "OPN/CLS",
            Category::Test => "TEST",
            Category::Status => "STATUS",
            Category::Info => "INFO",
            Category::Supervision => "SUPERV",
            Category::Unknown => "??????",
        }
    }
}

/// How the station sorts an event onto the operator's screen.
pub fn classify(d: &Decoded) -> Category {
    let Some(payload) = &d.payload else {
        return Category::Unknown;
    };
    match &payload.event {
        Event::Empty if d.frame.id == "NULL" => Category::Supervision,
        Event::Sia(sia) => match sia.events.first().map(|e| e.code.as_str()) {
            Some("RP" | "RX" | "TX" | "TS" | "TE") => Category::Test,
            Some("OP" | "CL" | "OA" | "CA" | "OR" | "CR" | "OG" | "CG") => Category::OpenClose,
            Some(code) if code.ends_with('A') => Category::Alarm,
            Some(code) if code.ends_with('R') => Category::Restore,
            Some(code) if code.ends_with('T') => Category::Trouble,
            _ => Category::Unknown,
        },
        Event::Cid(cid) => classify_cid(cid),
        _ => Category::Unknown,
    }
}

/// Contact ID: by qualifier (1 event, 3 restore, 6 status) and code range.
fn classify_cid(cid: &sia_dc09::payload::CidPayload) -> Category {
    let Ok(code) = cid.event.parse::<u16>() else {
        return Category::Unknown;
    };
    let restore = match cid.qualifier {
        '1' => false,
        '3' => true,
        '6' => return Category::Status,
        _ => return Category::Unknown,
    };
    match code {
        601..=616 => Category::Test,
        600..=699 => Category::Info,
        _ if cid.is_open_close() => Category::OpenClose,
        _ if restore => Category::Restore,
        374 => Category::Alarm,
        100..=199 => Category::Alarm,
        200..=599 => Category::Trouble,
        _ => Category::Unknown,
    }
}

/// Where a message stands.
pub enum Status {
    Pending,
    Reply {
        raw: Vec<u8>,
        decoded: Box<Result<(Decoded, Vec<Diag>), FrameError>>,
    },
    NoReply,
    Failed(String),
    /// Station mode: the station did not answer.
    Silent,
}

impl Status {
    /// Did the panel get the clean ACK it needs to stop retrying?
    pub fn delivered(&self) -> bool {
        match self {
            Status::Reply { decoded, .. } if decoded.is_ok() => {
                let Ok((d, problems)) = decoded.as_ref() else {
                    return false;
                };
                d.frame.id == "ACK"
                    && !d.has_errors()
                    && problems
                        .iter()
                        .all(|p| p.severity != sia_dc09::frame::Severity::Error)
            }
            _ => false,
        }
    }

    pub fn token(&self) -> String {
        match self {
            Status::Pending => "…".into(),
            Status::Reply { decoded, .. } => match decoded.as_ref() {
                Ok((d, _)) => decode::show(&d.frame.id),
                Err(_) => "???".into(),
            },
            Status::NoReply => "TIMEOUT".into(),
            Status::Silent => "SILENT".into(),
            Status::Failed(_) => "ERROR".into(),
        }
    }
}

/// One message the panel sent and everything learnt about it.
pub struct Entry {
    pub id: u64,
    pub clock: String,
    pub sent_at: Instant,
    pub frame: Vec<u8>,
    /// What the console's panel sent (panel mode only).
    pub message: Option<Message>,
    /// Where an incoming frame came from (station mode), e.g. `tcp 10.0.0.5:4021`.
    pub peer: Option<String>,
    /// The station saw this message within the last two minutes.
    pub duplicate: bool,
    /// The station's remarks (policy decisions, withheld replies).
    pub notes: Vec<String>,
    pub encrypted: bool,
    pub fault: Fault,
    /// The frame as the station decodes it (with the key).
    pub station: Result<Decoded, FrameError>,
    /// The frame as someone on the path decodes it (no key).
    pub eavesdropper: Result<Decoded, FrameError>,
    /// What a standards-conforming receiver would answer.
    pub verdict: Option<ReplyKind>,
    pub category: Category,
    pub status: Status,
    pub rtt: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Keypad,
    Queue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Operator,
    Wire,
    Eavesdropper,
    StationLog,
}

impl View {
    pub const ALL: [View; 4] = [
        View::Operator,
        View::Wire,
        View::Eavesdropper,
        View::StationLog,
    ];

    pub fn title(self) -> &'static str {
        match self {
            View::Operator => "OPERATOR",
            View::Wire => "WIRE",
            View::Eavesdropper => "EAVESDROPPER",
            View::StationLog => "STATION LOG",
        }
    }
}

pub struct Stats {
    pub duplicates: u64,
    pub sent: u64,
    pub acked: u64,
    pub refused: u64,
    pub timeouts: u64,
    pub errors: u64,
}

pub struct App {
    pub target: String,
    pub udp: bool,
    pub account: String,
    pub prefix: String,
    pub receiver: Option<String>,
    pub keys: KeyRing,
    pub key: Option<Key>,
    pub encrypt: bool,
    pub cid: bool,
    pub zone: u16,
    pub area: u8,
    pub user: u16,
    pub fault: Fault,
    /// Arm state as the panel last reported it (CL / OP).
    pub armed: Option<bool>,
    pub heartbeat: Option<Duration>,
    heartbeat_default: Duration,
    last_heartbeat: Instant,
    pub seq: u16,
    pub entries: Vec<Entry>,
    next_id: u64,
    pub focus: Focus,
    pub keypad: usize,
    pub selected: usize,
    pub view: View,
    pub scroll: u16,
    pub station: Option<Station>,
    /// Station mode: a real panel reports to us.
    pub listening: bool,
    /// Arrival times of incoming frames, for the traffic graph.
    pub arrivals: VecDeque<Instant>,
    /// This machine's address on the network, to point the panel at.
    pub lan_ip: Option<std::net::IpAddr>,
    pub station_log: VecDeque<String>,
    pub input: Option<String>,
    pub flash: Option<(Instant, String)>,
    /// Round-trip times in microseconds.
    pub rtt_history: VecDeque<u64>,
    pub stats: Stats,
    pub started: Instant,
    pub tick: u64,
    /// When the last frame went out / came back, for the link LEDs.
    pub last_tx: Option<Instant>,
    pub last_rx: Option<Instant>,
    jobs: Tx<Job>,
    done: Rx<Done>,
    logs: Option<Rx<String>>,
    frames: Option<Rx<Observed>>,
    pub quit: bool,
}

const MAX_ENTRIES: usize = 500;
const MAX_LOG_LINES: usize = 1000;

impl App {
    pub fn new(s: Settings) -> Result<App, String> {
        let mode = StationMode::parse(&s.station_mode).ok_or_else(|| {
            format!(
                "--reply must be one of AUTO, ACK, NAK, DUH, SILENT, FLAKY (got {:?})",
                s.station_mode
            )
        })?;
        let (station, feeds, target) = match (&s.target, &s.listen) {
            (Some(t), _) => (None, None, t.clone()),
            (None, bind) => {
                let (station, feeds) = Station::start(mode, s.keys.clone(), bind.as_deref())
                    .map_err(|e| match bind {
                        Some(b) => format!("could not listen on {b}: {e}"),
                        None => format!("could not start the built-in station: {e}"),
                    })?;
                let target = station.addr.to_string();
                (Some(station), Some(feeds), target)
            }
        };
        let listening = s.listen.is_some();
        let lan_ip = match station.as_ref() {
            Some(st) if listening && !st.addr.ip().is_unspecified() => Some(st.addr.ip()),
            Some(_) if listening => engine::lan_ip(),
            _ => None,
        };
        let (logs, frames) = match feeds {
            Some(f) => (Some(f.log), f.frames),
            None => (None, None),
        };
        let (jobs, done) = engine::spawn_sender(target.clone(), s.udp, s.timeout);
        let key = s
            .keys
            .candidates(Some(&s.account))
            .first()
            .map(|k| (*k).clone());
        let heartbeat_default = s.heartbeat.unwrap_or(Duration::from_secs(10));
        let mut app = App {
            target,
            udp: s.udp,
            account: s.account,
            prefix: s.prefix,
            receiver: s.receiver,
            keys: s.keys,
            encrypt: key.is_some(),
            key,
            cid: s.cid,
            zone: 1,
            area: 1,
            user: 1,
            fault: Fault::None,
            armed: None,
            heartbeat: s.heartbeat,
            heartbeat_default,
            last_heartbeat: Instant::now(),
            seq: 1,
            entries: Vec::new(),
            next_id: 1,
            focus: if listening {
                Focus::Queue
            } else {
                Focus::Keypad
            },
            keypad: 0,
            selected: 0,
            view: View::Operator,
            scroll: 0,
            station,
            listening,
            arrivals: VecDeque::new(),
            lan_ip,
            station_log: VecDeque::new(),
            input: None,
            flash: None,
            rtt_history: VecDeque::new(),
            stats: Stats {
                duplicates: 0,
                sent: 0,
                acked: 0,
                refused: 0,
                timeouts: 0,
                errors: 0,
            },
            started: Instant::now(),
            tick: 0,
            last_tx: None,
            last_rx: None,
            jobs,
            done,
            logs,
            frames,
            quit: false,
        };
        if listening {
            app.say(format!(
                "station listening on {} (tcp+udp) — point the panel here",
                app.target
            ));
        } else if app.station.is_some() {
            app.say(format!(
                "built-in station up on {} — reply mode {}",
                app.target,
                mode.label()
            ));
        } else {
            app.say(format!("panel armed — reporting to {}", app.target));
        }
        Ok(app)
    }

    fn say(&mut self, msg: impl Into<String>) {
        self.flash = Some((Instant::now(), msg.into()));
    }

    /// Event data (after `#acct|`) for a keypad button.
    fn event_data(&self, preset: &Preset) -> String {
        let addr = if preset.user { self.user } else { self.zone };
        if self.cid {
            format!("{} {:02} {:03}", preset.cid, self.area % 100, addr % 1000)
        } else {
            format!("Nri{}/{}{:03}", self.area, preset.sia, addr % 1000)
        }
    }

    /// Fire a keypad button.
    pub fn fire(&mut self, index: usize) {
        let Some(preset) = PRESETS.get(index) else {
            return;
        };
        if index == HEARTBEAT {
            self.transmit("NULL", String::new());
        } else {
            match preset.sia {
                "CL" => self.armed = Some(true),
                "OP" => self.armed = Some(false),
                _ => {}
            }
            let data = self.event_data(preset);
            let id = if self.cid { "ADM-CID" } else { "SIA-DCS" };
            self.transmit(id, format!("#{}|{data}", self.account));
        }
    }

    /// Send arbitrary event data typed by the user.
    fn fire_custom(&mut self, data: &str) {
        let data = data.trim();
        if data.is_empty() {
            return;
        }
        if !data.bytes().all(|b| (0x20..0x7F).contains(&b)) {
            self.say("event data must be printable ASCII");
            return;
        }
        let id = if self.cid { "ADM-CID" } else { "SIA-DCS" };
        self.transmit(id, format!("#{}|{data}", self.account));
    }

    fn transmit(&mut self, id: &str, body: String) {
        let offset = match self.fault {
            Fault::ClockLocal => -3600,
            Fault::ClockAhead => 300,
            _ => 0,
        };
        let message = Message {
            id: id.into(),
            seq: format!("{:04}", self.seq),
            receiver: self.receiver.clone(),
            prefix: Some(self.prefix.clone()),
            account: Some(self.account.clone()),
            data: Data {
                body,
                xdata: Vec::new(),
                timestamp: (self.fault != Fault::NoTimestamp)
                    .then(|| Timestamp::from_unix(now_unix() + offset).to_string()),
            },
        };
        self.seq = if self.seq >= 9999 { 1 } else { self.seq + 1 };
        let corrupt = match self.fault {
            Fault::BadCrc => Corrupt::Crc,
            Fault::BadLength => Corrupt::Length,
            _ => Corrupt::None,
        };
        let key = self.key.as_ref().filter(|_| self.encrypt);
        let enc = key.map(|k| Encryption {
            key: &k.bytes,
            pad: None,
        });
        let frame = message.encode(enc.as_ref(), corrupt);
        let inner = &frame[1..frame.len() - 1];
        let station = decode::decode(inner, &self.keys, Some(now_unix()), Window::default());
        let eavesdropper = decode::decode(
            inner,
            &KeyRing::default(),
            Some(now_unix()),
            Window::default(),
        );
        let verdict = station.as_ref().ok().and_then(decode::standard_reply);
        let category = station.as_ref().map_or(Category::Unknown, classify);
        let id = self.next_id;
        self.next_id += 1;
        let _ = self.jobs.send(Job::Send {
            id,
            frame: frame.clone(),
        });
        self.entries.insert(
            0,
            Entry {
                id,
                clock: Timestamp::now().to_string()[..8].to_string(),
                sent_at: Instant::now(),
                frame,
                message: Some(message),
                peer: None,
                duplicate: false,
                notes: Vec::new(),
                encrypted: key.is_some(),
                fault: self.fault,
                station,
                eavesdropper,
                verdict,
                category,
                status: Status::Pending,
                rtt: None,
            },
        );
        self.entries.truncate(MAX_ENTRIES);
        self.selected = 0;
        self.scroll = 0;
        self.stats.sent += 1;
        self.last_tx = Some(Instant::now());
    }

    /// Pull in finished transmissions and station log output.
    pub fn pump(&mut self) {
        while let Ok(done) = self.done.try_recv() {
            let keys = self.keys.clone();
            let Some(entry) = self.entries.iter_mut().find(|e| e.id == done.id) else {
                continue;
            };
            entry.rtt = Some(done.rtt);
            entry.status = match done.result {
                Ok(Some(raw)) => {
                    let Some(sent) = &entry.message else {
                        continue;
                    };
                    let decoded = check_reply(sent, entry.encrypted, &raw, &keys);
                    Status::Reply {
                        raw,
                        decoded: Box::new(decoded),
                    }
                }
                Ok(None) => Status::NoReply,
                Err(e) => Status::Failed(e),
            };
            match &entry.status {
                s if s.delivered() => self.stats.acked += 1,
                Status::Reply { .. } => self.stats.refused += 1,
                Status::NoReply => self.stats.timeouts += 1,
                _ => self.stats.errors += 1,
            }
            if matches!(entry.status, Status::Reply { .. }) {
                self.last_rx = Some(Instant::now());
                self.rtt_history
                    .push_back(done.rtt.as_micros().min(u64::MAX as u128) as u64);
                if self.rtt_history.len() > 200 {
                    self.rtt_history.pop_front();
                }
            }
        }
        let mut incoming = Vec::new();
        if let Some(frames) = &self.frames {
            while let Ok(o) = frames.try_recv() {
                incoming.push(o);
            }
        }
        for o in incoming {
            self.ingest(o);
        }
        if let Some(logs) = &self.logs {
            while let Ok(block) = logs.try_recv() {
                for line in block.lines() {
                    self.station_log.push_back(decode::printable_line(line));
                }
            }
            while self.station_log.len() > MAX_LOG_LINES {
                self.station_log.pop_front();
            }
        }
        if let Some(every) = self.heartbeat {
            if self.last_heartbeat.elapsed() >= every {
                self.last_heartbeat = Instant::now();
                self.fire(HEARTBEAT);
            }
        }
    }

    /// Station mode: record a frame a real panel sent, and our answer.
    fn ingest(&mut self, o: Observed) {
        if o.frame.len() < 2 {
            return;
        }
        let inner = &o.frame[1..o.frame.len() - 1];
        let window = Window::default();
        let station = decode::decode(inner, &self.keys, Some(o.at), window);
        let eavesdropper = decode::decode(inner, &KeyRing::default(), Some(o.at), window);
        let verdict = station.as_ref().ok().and_then(decode::standard_reply);
        let category = station.as_ref().map_or(Category::Unknown, classify);
        let encrypted = station.as_ref().is_ok_and(|d| d.frame.encrypted);
        let status = match o.reply {
            Some(reply) if reply.len() >= 2 => {
                let raw = reply[1..reply.len() - 1].to_vec();
                let decoded =
                    decode::decode(&raw, &self.keys, None, window).map(|d| (d, Vec::new()));
                self.last_tx = Some(Instant::now());
                Status::Reply {
                    raw,
                    decoded: Box::new(decoded),
                }
            }
            _ => Status::Silent,
        };
        match &status {
            s if s.delivered() => self.stats.acked += 1,
            Status::Reply { .. } => self.stats.refused += 1,
            _ => self.stats.timeouts += 1,
        }
        self.stats.sent += 1;
        if o.duplicate {
            self.stats.duplicates += 1;
        }
        let id = self.next_id;
        self.next_id += 1;
        let clock = Timestamp::from_unix(o.at).to_string();
        self.entries.insert(
            0,
            Entry {
                id,
                clock: clock[..8.min(clock.len())].to_string(),
                sent_at: Instant::now(),
                frame: o.frame,
                message: None,
                peer: Some(format!("{} {}", o.transport, o.peer)),
                duplicate: o.duplicate,
                notes: o.notes,
                encrypted,
                fault: Fault::None,
                station,
                eavesdropper,
                verdict,
                category,
                status,
                rtt: None,
            },
        );
        self.entries.truncate(MAX_ENTRIES);
        // Keep the operator's selection on the same message while browsing.
        if self.selected > 0 {
            self.selected = (self.selected + 1).min(self.entries.len() - 1);
        }
        self.last_rx = Some(Instant::now());
        self.arrivals.push_back(Instant::now());
        while self.arrivals.len() > 5000 {
            self.arrivals.pop_front();
        }
    }

    pub fn selected_entry(&self) -> Option<&Entry> {
        self.entries.get(self.selected)
    }

    pub fn station_mode(&self) -> Option<StationMode> {
        self.station.as_ref().map(|s| s.mode)
    }

    pub fn key(&mut self, key: KeyEvent) {
        if key.kind != KeyEventKind::Press {
            return;
        }
        if let Some(input) = self.input.as_mut() {
            match key.code {
                KeyCode::Esc => self.input = None,
                KeyCode::Enter => {
                    let text = self.input.take().unwrap_or_default();
                    self.fire_custom(&text);
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) if input.len() < 120 && (' '..='~').contains(&c) => {
                    input.push(c);
                }
                _ => {}
            }
            return;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if self.listening {
            self.station_key(key.code, ctrl);
            return;
        }
        match key.code {
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Tab | KeyCode::BackTab => {
                self.focus = match self.focus {
                    Focus::Keypad => Focus::Queue,
                    Focus::Queue => Focus::Keypad,
                }
            }
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1),
            KeyCode::Enter | KeyCode::Char(' ') => {
                if self.focus == Focus::Keypad {
                    self.fire(self.keypad);
                }
            }
            KeyCode::Char(c @ '1'..='9') => self.fire(c as usize - '1' as usize),
            KeyCode::Char('0') => self.fire(9),
            KeyCode::Char('n') => self.fire(HEARTBEAT),
            KeyCode::Char('+') | KeyCode::Char('=') => {
                self.zone = if self.zone >= 999 { 1 } else { self.zone + 1 }
            }
            KeyCode::Char('-') => self.zone = if self.zone <= 1 { 999 } else { self.zone - 1 },
            KeyCode::Char(']') => self.area = if self.area >= 99 { 1 } else { self.area + 1 },
            KeyCode::Char('[') => self.area = if self.area <= 1 { 99 } else { self.area - 1 },
            KeyCode::Char('>') | KeyCode::Char('.') => {
                self.user = if self.user >= 999 { 1 } else { self.user + 1 }
            }
            KeyCode::Char('<') | KeyCode::Char(',') => {
                self.user = if self.user <= 1 { 999 } else { self.user - 1 }
            }
            KeyCode::Char('m') => {
                self.cid = !self.cid;
                self.say(if self.cid {
                    "format: Contact ID (ADM-CID)"
                } else {
                    "format: SIA DC-03 (SIA-DCS)"
                });
            }
            KeyCode::Char('e') => {
                if self.key.is_some() {
                    self.encrypt = !self.encrypt;
                    self.say(if self.encrypt {
                        "encryption ON — payload hidden from the wire"
                    } else {
                        "encryption OFF — everything travels in clear text"
                    });
                } else {
                    self.say("no key configured — start with --key or --key-file to encrypt");
                }
            }
            KeyCode::Char('t') => {
                self.udp = !self.udp;
                let _ = self.jobs.send(Job::Transport(self.udp));
                self.say(if self.udp {
                    "transport: UDP"
                } else {
                    "transport: TCP"
                });
            }
            KeyCode::Char('f') => {
                self.fault = self.fault.next();
                self.say(format!("fault injection: {}", self.fault.label()));
            }
            KeyCode::Char('h') => {
                self.heartbeat = match self.heartbeat {
                    Some(_) => None,
                    None => Some(self.heartbeat_default),
                };
                self.last_heartbeat = Instant::now();
                self.say(match self.heartbeat {
                    Some(d) => format!("auto heartbeat every {} s", d.as_secs()),
                    None => "auto heartbeat off".into(),
                });
            }
            KeyCode::Char('r') => {
                if let Some(station) = self.station.as_mut() {
                    let mode = station.mode.next();
                    station.set_mode(mode);
                    self.say(format!("station reply mode → {}", mode.label()));
                } else {
                    self.say("remote station — its reply behaviour is not ours to change");
                }
            }
            KeyCode::Char('v') | KeyCode::Right => {
                let i = View::ALL.iter().position(|v| *v == self.view).unwrap_or(0);
                self.view = View::ALL[(i + 1) % View::ALL.len()];
                self.scroll = 0;
            }
            KeyCode::Left => {
                let i = View::ALL.iter().position(|v| *v == self.view).unwrap_or(0);
                self.view = View::ALL[(i + View::ALL.len() - 1) % View::ALL.len()];
                self.scroll = 0;
            }
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::Char('c') | KeyCode::Char('/') => self.input = Some(String::new()),
            KeyCode::Char('x') => {
                self.entries.clear();
                self.station_log.clear();
                self.selected = 0;
                self.say("screens cleared");
            }
            _ => {}
        }
    }

    /// Keys in station mode: the panel sends, the operator watches.
    fn station_key(&mut self, code: KeyCode, ctrl: bool) {
        match code {
            KeyCode::Char('c') if ctrl => self.quit = true,
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1),
            KeyCode::Home | KeyCode::Char('g') => {
                self.selected = 0;
                self.scroll = 0;
            }
            KeyCode::Char('r') => {
                if let Some(station) = self.station.as_mut() {
                    let mode = station.mode.next();
                    station.set_mode(mode);
                    self.say(format!("station now answers {}", mode.label()));
                }
            }
            KeyCode::Char('f') => {
                if let Some(station) = self.station.as_mut() {
                    let fault = station.fault.next();
                    station.set_fault(fault);
                    self.say(format!("station fault: {}", fault.label()));
                }
            }
            KeyCode::Char('v') | KeyCode::Right | KeyCode::Tab => self.cycle_view(1),
            KeyCode::Left | KeyCode::BackTab => self.cycle_view(-1),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_add(5),
            KeyCode::PageUp => self.scroll = self.scroll.saturating_sub(5),
            KeyCode::Char('x') => {
                self.entries.clear();
                self.station_log.clear();
                self.selected = 0;
                self.say("screens cleared");
            }
            KeyCode::Char(_) | KeyCode::Enter => self.say(
                "station mode: events come from the panel — r reply · f fault · v inspect · q quit",
            ),
            _ => {}
        }
    }

    fn cycle_view(&mut self, delta: i32) {
        let n = View::ALL.len() as i32;
        let i = View::ALL.iter().position(|v| *v == self.view).unwrap_or(0) as i32;
        self.view = View::ALL[(i + delta).rem_euclid(n) as usize];
        self.scroll = 0;
    }

    /// Port the station listens on.
    pub fn listen_port(&self) -> u16 {
        self.station.as_ref().map_or(0, |s| s.addr.port())
    }

    pub fn station_fault(&self) -> Option<StationFault> {
        self.station.as_ref().map(|s| s.fault)
    }

    fn move_cursor(&mut self, delta: i32) {
        match self.focus {
            Focus::Keypad => {
                let n = PRESETS.len() as i32;
                self.keypad = ((self.keypad as i32 + delta).rem_euclid(n)) as usize;
            }
            Focus::Queue => {
                if self.entries.is_empty() {
                    return;
                }
                let n = self.entries.len() as i32;
                self.selected = (self.selected as i32 + delta).clamp(0, n - 1) as usize;
                self.scroll = 0;
            }
        }
    }
}

fn run_loop<B: Backend>(terminal: &mut Terminal<B>, app: &mut App) -> std::io::Result<()> {
    while !app.quit {
        app.pump();
        terminal.draw(|f| ui::draw(f, app))?;
        app.tick = app.tick.wrapping_add(1);
        if event::poll(Duration::from_millis(80))? {
            match event::read()? {
                TermEvent::Key(key) => app.key(key),
                TermEvent::Resize(..) => {}
                _ => {}
            }
        }
    }
    Ok(())
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(
        std::io::stdout(),
        LeaveAlternateScreen,
        crossterm::cursor::Show
    );
}

/// Run the console until the user quits.
pub fn run(settings: Settings) -> Result<(), String> {
    use std::io::IsTerminal;
    if !std::io::stdout().is_terminal() {
        return Err("the console needs an interactive terminal".into());
    }
    let mut app = App::new(settings)?;
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
    enable_raw_mode().map_err(|e| format!("terminal: {e}"))?;
    if let Err(e) = execute!(std::io::stdout(), EnterAlternateScreen) {
        restore_terminal();
        return Err(format!("terminal: {e}"));
    }
    let result = Terminal::new(CrosstermBackend::new(std::io::stdout()))
        .and_then(|mut t| run_loop(&mut t, &mut app));
    restore_terminal();
    result.map_err(|e| format!("terminal: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn settings(keys: KeyRing) -> Settings {
        Settings {
            target: None,
            udp: false,
            account: "1234".into(),
            prefix: "0".into(),
            receiver: None,
            keys,
            timeout: Duration::from_secs(3),
            station_mode: "AUTO".into(),
            heartbeat: None,
            cid: false,
            listen: None,
        }
    }

    fn wait(app: &mut App) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while app
            .entries
            .iter()
            .any(|e| matches!(e.status, Status::Pending))
        {
            assert!(Instant::now() < deadline, "no reply from built-in station");
            std::thread::sleep(Duration::from_millis(10));
            app.pump();
        }
        // Let the station's log catch up.
        std::thread::sleep(Duration::from_millis(50));
        app.pump();
    }

    fn screen(app: &App) -> String {
        let mut t = Terminal::new(TestBackend::new(160, 48)).unwrap();
        t.draw(|f| ui::draw(f, app)).unwrap();
        let buf = t.backend().buffer().clone();
        let mut s = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                s.push_str(buf[(x, y)].symbol());
            }
            s.push('\n');
        }
        s
    }

    #[test]
    fn panel_to_builtin_station_round_trip() {
        let keys = KeyRing {
            keys: sia_dc09::crypto::key_candidates("ascii:0123456789abcdef").unwrap(),
            ..KeyRing::default()
        };
        let mut app = App::new(settings(keys)).unwrap();
        assert!(app.encrypt);
        app.fire(0); // burglary
        app.cid = true;
        app.fire(1); // fire, Contact ID
        app.fire(HEARTBEAT);
        wait(&mut app);
        assert_eq!(app.stats.acked, 3, "all three should be ACKed");
        assert_eq!(app.entries[2].category, Category::Alarm);
        assert_eq!(app.entries[0].category, Category::Supervision);
        assert!(app.station_log.iter().any(|l| l.contains("Burglary Alarm")));

        // The eavesdropper sees the account but not the event.
        let eav = app.entries[2].eavesdropper.as_ref().unwrap();
        assert!(eav.payload.is_none());
        assert_eq!(eav.account(), Some("1234"));

        app.selected = 2;
        let s = screen(&app);
        assert!(s.contains("Burglary Alarm"), "{s}");
        assert!(s.contains("ACK"), "{s}");
        app.view = View::Eavesdropper;
        let s = screen(&app);
        assert!(s.contains("1234"), "{s}");
    }

    #[test]
    fn faults_and_station_modes() {
        let mut app = App::new(settings(KeyRing::default())).unwrap();
        assert!(!app.encrypt);
        app.fault = Fault::ClockLocal;
        app.fire(0);
        wait(&mut app);
        assert_eq!(app.entries[0].status.token(), "NAK");
        assert_eq!(app.entries[0].verdict, Some(ReplyKind::Nak));

        app.fault = Fault::None;
        app.station.as_mut().unwrap().set_mode(StationMode::Duh);
        app.fire(0);
        wait(&mut app);
        assert_eq!(app.entries[0].status.token(), "DUH");
        for view in View::ALL {
            app.view = view;
            let _ = screen(&app);
        }
    }

    /// Station mode: a "real" panel (a plain client) reports in over one TCP
    /// connection; the console records it, and reply mode changes apply to
    /// that open connection.
    #[test]
    fn station_mode_sees_a_real_panel() {
        let key = sia_dc09::crypto::key_candidates("ascii:0123456789abcdef").unwrap();
        let keys = KeyRing {
            keys: key.clone(),
            ..KeyRing::default()
        };
        let mut s = settings(keys);
        s.listen = Some("127.0.0.1:0".into());
        let mut app = App::new(s).unwrap();
        assert!(app.listening);
        let mut panel =
            sia_dc09::client::Client::new(&app.target, false, Duration::from_secs(3)).unwrap();
        let send = |panel: &mut sia_dc09::client::Client, id: &str, seq: u16, body: &str| {
            let m = Message {
                id: id.into(),
                seq: format!("{seq:04}"),
                prefix: Some("0".into()),
                account: Some("1234".into()),
                data: Data {
                    body: body.into(),
                    timestamp: Some(Timestamp::now().to_string()),
                    ..Data::default()
                },
                ..Message::default()
            };
            let enc = Encryption {
                key: &key[0].bytes,
                pad: None,
            };
            panel
                .exchange(&m.encode(Some(&enc), Corrupt::None))
                .unwrap()
        };
        assert!(send(&mut panel, "ADM-CID", 1, "#1234|1130 01 005").is_some());
        assert!(send(&mut panel, "ADM-CID", 2, "#1234|340101003").is_some());
        assert!(send(&mut panel, "ADM-CID", 3, "#1234|6602 00 000").is_some());
        assert!(send(&mut panel, "SIA-DCS", 4, "#1234|Nri1/FA012^Kitchen^").is_some());
        assert!(send(&mut panel, "NULL", 5, "").is_some());
        app.station.as_mut().unwrap().set_mode(StationMode::Silent);
        assert!(send(&mut panel, "ADM-CID", 6, "#1234|1130 01 006").is_none());

        let deadline = Instant::now() + Duration::from_secs(3);
        while app.entries.len() < 6 {
            assert!(Instant::now() < deadline, "station did not report frames");
            std::thread::sleep(Duration::from_millis(10));
            app.pump();
        }
        let e = &app.entries;
        assert!(matches!(e[0].status, Status::Silent));
        assert_eq!(e[1].category, Category::Supervision);
        assert_eq!(e[2].category, Category::Alarm);
        assert_eq!(e[3].category, Category::Status, "Q6 test report");
        assert_eq!(e[4].category, Category::OpenClose, "compact 3401 = arm");
        assert_eq!(e[5].category, Category::Alarm);
        assert!(e[5].status.delivered(), "encrypted ACK sent back");
        assert_eq!(app.stats.acked, 5);
        assert_eq!(app.stats.timeouts, 1);

        let s = screen(&app);
        assert!(s.contains("REPORTING PANELS"), "{s}");
        assert!(s.contains("#1234"), "{s}");
        assert!(s.contains("E130 Burglary alarm"), "{s}");
        assert!(s.contains("CLOSING (armed)"), "{s}");
        assert!(s.contains("Kitchen"), "{s}");
        app.selected = 4;
        app.view = View::Operator;
        let d = app.entries[4].station.as_ref().unwrap();
        assert!(
            d.diags.iter().any(|x| x.code == "cid-layout"),
            "compact layout flagged"
        );
        for view in View::ALL {
            app.view = view;
            let _ = screen(&app);
        }
    }

    #[test]
    fn classification() {
        let keys = KeyRing::default();
        let cat = |id: &str, body: &str| {
            let m = Message {
                id: id.into(),
                seq: "0001".into(),
                prefix: Some("0".into()),
                account: Some("1234".into()),
                data: Data {
                    body: body.into(),
                    ..Data::default()
                },
                ..Message::default()
            };
            let f = m.encode(None, Corrupt::None);
            classify(&decode::decode(&f[1..f.len() - 1], &keys, None, Window::default()).unwrap())
        };
        assert_eq!(cat("SIA-DCS", "#1234|Nri1/BA001"), Category::Alarm);
        assert_eq!(cat("SIA-DCS", "#1234|Nri1/BR001"), Category::Restore);
        assert_eq!(cat("SIA-DCS", "#1234|Nri1/AT001"), Category::Trouble);
        assert_eq!(cat("SIA-DCS", "#1234|Nri1/CL001"), Category::OpenClose);
        assert_eq!(cat("SIA-DCS", "#1234|Nri1/RP000"), Category::Test);
        assert_eq!(cat("ADM-CID", "#1234|1130 01 001"), Category::Alarm);
        assert_eq!(cat("ADM-CID", "#1234|3130 01 001"), Category::Restore);
        assert_eq!(cat("ADM-CID", "#1234|1301 01 000"), Category::Trouble);
        assert_eq!(cat("ADM-CID", "#1234|3401 01 001"), Category::OpenClose);
        assert_eq!(cat("ADM-CID", "#1234|6130 01 001"), Category::Status);
        assert_eq!(cat("ADM-CID", "#1234|1570 01 001"), Category::Trouble);
        assert_eq!(cat("ADM-CID", "#1234|1602 00 000"), Category::Test);
        assert_eq!(cat("ADM-CID", "#1234|1625 00 000"), Category::Info);
        assert_eq!(cat("ADM-CID", "#1234|4130 01 001"), Category::Unknown);
        assert_eq!(cat("NULL", ""), Category::Supervision);
    }
}
