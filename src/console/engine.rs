//! The moving parts behind the console: a background sender (the panel's
//! communicator) and a monitoring station, either private to the console
//! or listening on the network for a real panel.

use sia_dc09::client::Client;
use sia_dc09::decode::{KeyRing, ReplyKind};
use sia_dc09::frame::Corrupt;
use sia_dc09::log::{Format, Output};
use sia_dc09::server::{Config, Faults, Observed, Receiver, ReplyMode};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver as Rx, Sender as Tx};
use std::time::{Duration, Instant};

/// Work for the communicator thread.
pub enum Job {
    Send {
        id: u64,
        frame: Vec<u8>,
    },
    /// Switch between TCP (false) and UDP (true); drops the connection.
    Transport(bool),
}

/// Outcome of one transmission.
pub struct Done {
    pub id: u64,
    pub result: Result<Option<Vec<u8>>, String>,
    pub rtt: Duration,
}

/// Start the communicator: one message at a time, like a real panel.
pub fn spawn_sender(target: String, udp: bool, timeout: Duration) -> (Tx<Job>, Rx<Done>) {
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    std::thread::Builder::new()
        .name("console-sender".into())
        .spawn(move || {
            let mut udp = udp;
            let mut client: Option<Client> = None;
            for job in job_rx {
                match job {
                    Job::Transport(u) => {
                        udp = u;
                        client = None;
                    }
                    Job::Send { id, frame } => {
                        let started = Instant::now();
                        let result = match client.as_mut() {
                            Some(c) => Ok(c),
                            None => Client::new(&target, udp, timeout)
                                .map(|c| client.insert(c))
                                .map_err(|e| e.to_string()),
                        }
                        .and_then(|c| c.exchange(&frame).map_err(|e| e.to_string()));
                        let done = Done {
                            id,
                            result,
                            rtt: started.elapsed(),
                        };
                        if done_tx.send(done).is_err() {
                            break;
                        }
                    }
                }
            }
        })
        .expect("spawn sender thread");
    (job_tx, done_rx)
}

/// How the built-in station answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StationMode {
    Auto,
    Ack,
    Nak,
    Duh,
    Silent,
    /// ACK, but withhold every second reply.
    Flaky,
}

impl StationMode {
    pub const ALL: [StationMode; 6] = [
        StationMode::Auto,
        StationMode::Ack,
        StationMode::Nak,
        StationMode::Duh,
        StationMode::Silent,
        StationMode::Flaky,
    ];

    pub fn label(self) -> &'static str {
        match self {
            StationMode::Auto => "AUTO",
            StationMode::Ack => "ACK",
            StationMode::Nak => "NAK",
            StationMode::Duh => "DUH",
            StationMode::Silent => "SILENT",
            StationMode::Flaky => "FLAKY",
        }
    }

    pub fn parse(s: &str) -> Option<StationMode> {
        StationMode::ALL
            .into_iter()
            .find(|m| m.label().eq_ignore_ascii_case(s))
            .or_else(|| {
                s.eq_ignore_ascii_case("none")
                    .then_some(StationMode::Silent)
            })
    }

    pub fn next(self) -> StationMode {
        let i = StationMode::ALL
            .iter()
            .position(|m| *m == self)
            .unwrap_or(0);
        StationMode::ALL[(i + 1) % StationMode::ALL.len()]
    }

    fn reply(self) -> ReplyMode {
        match self {
            StationMode::Auto => ReplyMode::Auto,
            StationMode::Ack | StationMode::Flaky => ReplyMode::Fixed(ReplyKind::Ack),
            StationMode::Nak => ReplyMode::Fixed(ReplyKind::Nak),
            StationMode::Duh => ReplyMode::Fixed(ReplyKind::Duh),
            StationMode::Silent => ReplyMode::Silent,
        }
    }
}

/// Station-side misbehaviour, to see how the panel copes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StationFault {
    None,
    Late,
    BadCrc,
    BadLength,
}

impl StationFault {
    pub fn label(self) -> &'static str {
        match self {
            StationFault::None => "none",
            StationFault::Late => "reply 3 s late",
            StationFault::BadCrc => "reply with bad CRC",
            StationFault::BadLength => "reply with bad length",
        }
    }

    pub fn next(self) -> StationFault {
        match self {
            StationFault::None => StationFault::Late,
            StationFault::Late => StationFault::BadCrc,
            StationFault::BadCrc => StationFault::BadLength,
            StationFault::BadLength => StationFault::None,
        }
    }
}

fn faults(mode: StationMode, fault: StationFault) -> Faults {
    Faults {
        delay: if fault == StationFault::Late {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        },
        drop_every: if mode == StationMode::Flaky { 2 } else { 0 },
        corrupt: match fault {
            StationFault::BadCrc => Corrupt::Crc,
            StationFault::BadLength => Corrupt::Length,
            _ => Corrupt::None,
        },
    }
}

/// Log sink that forwards each block the receiver writes to the UI.
struct ChannelSink(Tx<String>);

impl Write for ChannelSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let _ = self.0.send(String::from_utf8_lossy(buf).into_owned());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A monitoring station run by the console.
pub struct Station {
    pub addr: SocketAddr,
    pub mode: StationMode,
    pub fault: StationFault,
    rx: Arc<Receiver>,
}

/// What a running station reports back to the console.
pub struct StationFeeds {
    pub log: Rx<String>,
    /// Every frame handled (only for a public station).
    pub frames: Option<Rx<Observed>>,
}

fn bind_pair(addr: &str) -> io::Result<(TcpListener, UdpSocket)> {
    let tcp = TcpListener::bind(addr)?;
    let udp = UdpSocket::bind(tcp.local_addr()?)?;
    Ok((tcp, udp))
}

impl Station {
    /// Start a station on TCP and UDP. With `bind`, listen there for a real
    /// panel; without it, on a free loopback port for the console's own panel.
    pub fn start(
        mode: StationMode,
        keys: KeyRing,
        bind: Option<&str>,
    ) -> io::Result<(Station, StationFeeds)> {
        let (tcp, udp) = match bind {
            Some(addr) => bind_pair(addr)?,
            // The UDP port can be taken by someone else; try a few.
            None => {
                let mut attempt = 0;
                loop {
                    match bind_pair("127.0.0.1:0") {
                        Ok(pair) => break pair,
                        Err(e) if attempt >= 4 => return Err(e),
                        Err(_) => attempt += 1,
                    }
                }
            }
        };
        let addr = tcp.local_addr()?;
        let (log_tx, log) = mpsc::channel();
        let (observer, frames) = if bind.is_some() {
            let (tx, rx) = mpsc::channel::<Observed>();
            let observer: sia_dc09::server::Observer = Arc::new(move |o| {
                let _ = tx.send(o);
            });
            (Some(observer), Some(rx))
        } else {
            (None, None)
        };
        let cfg = Config {
            reply: mode.reply(),
            keys,
            faults: faults(mode, StationFault::None),
            observer,
            ..Config::default()
        };
        let out = Output::new(Format::Text, false, Box::new(ChannelSink(log_tx)));
        let rx = Arc::new(Receiver::new(cfg, out));

        let tcp_rx = Arc::clone(&rx);
        std::thread::Builder::new()
            .name("station-tcp".into())
            .spawn(move || tcp_rx.run_tcp(tcp))?;
        let udp_rx = Arc::clone(&rx);
        std::thread::Builder::new()
            .name("station-udp".into())
            .spawn(move || udp_rx.run_udp(udp))?;

        Ok((
            Station {
                addr,
                mode,
                fault: StationFault::None,
                rx,
            },
            StationFeeds { log, frames },
        ))
    }

    /// Change how the station answers, effective for open connections too.
    pub fn set_mode(&mut self, mode: StationMode) {
        self.mode = mode;
        self.rx.set_reply_mode(mode.reply());
        self.rx.set_faults(faults(mode, self.fault));
    }

    pub fn set_fault(&mut self, fault: StationFault) {
        self.fault = fault;
        self.rx.set_faults(faults(self.mode, fault));
    }
}

/// This machine's address on the local network: the source address the OS
/// would use to reach a public host. Connecting a UDP socket sends nothing.
pub fn lan_ip() -> Option<std::net::IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}
