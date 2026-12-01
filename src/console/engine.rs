//! The moving parts behind the console: a background sender (the panel's
//! communicator) and an optional built-in monitoring station.

use sia_dc09::client::Client;
use sia_dc09::decode::{KeyRing, ReplyKind};
use sia_dc09::log::{Format, Output};
use sia_dc09::server::{Config, Faults, Receiver, ReplyMode};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc::{self, Receiver as Rx, Sender as Tx};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Work for the communicator thread.
pub enum Job {
    Send {
        id: u64,
        frame: Vec<u8>,
    },
    /// Switch between TCP (false) and UDP (true); drops the connection.
    Transport(bool),
    /// Drop the TCP connection so the next message opens a new one.
    Disconnect,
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
                    Job::Disconnect => {
                        if let Some(c) = client.as_mut() {
                            c.disconnect();
                        }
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

    fn config(self, keys: KeyRing) -> Config {
        let reply = match self {
            StationMode::Auto => ReplyMode::Auto,
            StationMode::Ack | StationMode::Flaky => ReplyMode::Fixed(ReplyKind::Ack),
            StationMode::Nak => ReplyMode::Fixed(ReplyKind::Nak),
            StationMode::Duh => ReplyMode::Fixed(ReplyKind::Duh),
            StationMode::Silent => ReplyMode::Silent,
        };
        Config {
            reply,
            keys,
            faults: Faults {
                drop_every: if self == StationMode::Flaky { 2 } else { 0 },
                ..Faults::default()
            },
            ..Config::default()
        }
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

/// A monitoring station running inside the console, on loopback.
pub struct Station {
    pub addr: SocketAddr,
    pub mode: StationMode,
    keys: KeyRing,
    log_tx: Tx<String>,
    current: Arc<Mutex<Arc<Receiver>>>,
}

fn receiver(mode: StationMode, keys: KeyRing, log: &Tx<String>) -> Arc<Receiver> {
    let out = Output::new(Format::Text, false, Box::new(ChannelSink(log.clone())));
    Arc::new(Receiver::new(mode.config(keys), out))
}

impl Station {
    /// Bind TCP and UDP on the same loopback port and start serving.
    pub fn start(mode: StationMode, keys: KeyRing) -> io::Result<(Station, Rx<String>)> {
        let (log_tx, log_rx) = mpsc::channel();
        // The UDP port can be taken by someone else; try a few TCP ports.
        let mut attempt = 0;
        let (tcp, udp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0")?;
            match UdpSocket::bind(tcp.local_addr()?) {
                Ok(udp) => break (tcp, udp),
                Err(e) if attempt >= 4 => return Err(e),
                Err(_) => attempt += 1,
            }
        };
        let addr = tcp.local_addr()?;
        let current = Arc::new(Mutex::new(receiver(mode, keys.clone(), &log_tx)));

        let cur = Arc::clone(&current);
        std::thread::Builder::new()
            .name("station-tcp".into())
            .spawn(move || {
                for stream in tcp.incoming().flatten() {
                    let rx = Arc::clone(&cur.lock().unwrap_or_else(|e| e.into_inner()));
                    let _ = std::thread::Builder::new()
                        .name("station-conn".into())
                        .spawn(move || rx.serve_tcp(stream));
                }
            })?;

        let cur = Arc::clone(&current);
        std::thread::Builder::new()
            .name("station-udp".into())
            .spawn(move || {
                let mut buf = vec![0u8; 8192];
                while let Ok((n, peer)) = udp.recv_from(&mut buf) {
                    let rx = Arc::clone(&cur.lock().unwrap_or_else(|e| e.into_inner()));
                    if let Some(reply) = rx.handle_datagram(&buf[..n], peer) {
                        let _ = udp.send_to(&reply, peer);
                    }
                }
            })?;

        Ok((
            Station {
                addr,
                mode,
                keys,
                log_tx,
                current,
            },
            log_rx,
        ))
    }

    /// Change how the station answers. Connections opened from now on use
    /// the new behaviour; the caller should drop its current connection.
    pub fn set_mode(&mut self, mode: StationMode) {
        self.mode = mode;
        let rx = receiver(mode, self.keys.clone(), &self.log_tx);
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = rx;
    }
}
