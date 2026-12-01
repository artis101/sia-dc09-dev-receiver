//! A transparent TCP proxy that sits between a panel and its real receiver
//! and explains everything flowing in both directions. Bytes are forwarded
//! unmodified.

use crate::decode::{self, KeyRing, Window, show_bytes};
use crate::frame::{CR, LF};
use crate::json;
use crate::log::{Dir, Format, Output, clock};
use crate::net::{self, IpNet};
use crate::stream::{Chunk, Deframer};
use crate::timestamp::{Timestamp, now_unix};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Proxy {
    /// `host:port` of the real receiver.
    pub upstream: String,
    pub keys: KeyRing,
    pub out: Output,
    pub allow: Vec<IpNet>,
    pub max_connections: usize,
    /// Close a relayed connection after this much silence in one direction.
    pub idle: Duration,
    /// Simultaneous connections allowed from one address.
    pub max_connections_per_ip: usize,
    active: AtomicUsize,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    last_reject_log: AtomicI64,
}

impl Proxy {
    pub fn new(upstream: String, keys: KeyRing, out: Output) -> Proxy {
        Proxy {
            upstream,
            keys,
            out,
            allow: Vec::new(),
            max_connections: 32,
            idle: Duration::from_secs(300),
            max_connections_per_ip: 4,
            active: AtomicUsize::new(0),
            per_ip: Mutex::new(HashMap::new()),
            last_reject_log: AtomicI64::new(0),
        }
    }

    /// Log a refused connection, at most once per second.
    fn log_rejection(&self, addr: SocketAddr, why: &str) {
        let now = now_unix();
        if self.last_reject_log.swap(now, Ordering::SeqCst) != now {
            self.out
                .status(&format!("rejected connection from {addr}: {why}"));
        }
    }

    /// Reserve a slot for `ip`; `false` if a limit is reached.
    fn acquire(&self, ip: IpAddr) -> Result<(), &'static str> {
        let mut per_ip = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if self.active.load(Ordering::SeqCst) >= self.max_connections {
            return Err("connection limit reached");
        }
        let n = per_ip.entry(ip).or_insert(0);
        if *n >= self.max_connections_per_ip {
            return Err("per-address connection limit reached");
        }
        *n += 1;
        self.active.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn release(&self, ip: IpAddr) {
        let mut per_ip = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        self.active.fetch_sub(1, Ordering::SeqCst);
        if let Some(n) = per_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                per_ip.remove(&ip);
            }
        }
    }

    fn explain(&self, dir: Dir, label: &str, peer: &str, chunk: Chunk) {
        match chunk {
            Chunk::Garbage(bytes) => {
                self.out.text(&format!(
                    "{} !! {label} {peer}: {} byte(s) outside any frame: {}\n",
                    clock(),
                    bytes.len(),
                    show_bytes(&bytes[..bytes.len().min(120)])
                ));
            }
            Chunk::Frame(raw) => {
                let mut wire = vec![LF];
                wire.extend_from_slice(&raw);
                wire.push(CR);
                self.out.capture(dir, "tcp", peer, &wire);
                let decoded = decode::decode(&raw, &self.keys, Some(now_unix()), Window::default());
                match self.out.format {
                    Format::Text => {
                        let arrow = if dir == Dir::Rx { ">>" } else { "<<" };
                        let block = match &decoded {
                            Ok(d) => format!(
                                "{} {arrow} {label} {peer} {}\n{}",
                                clock(),
                                d.headline(),
                                d.render_text("     ", self.out.verbose)
                            ),
                            Err(e) => format!(
                                "{} {arrow} {label} {peer} UNPARSEABLE FRAME: {e}\n     Raw       : {}\n",
                                clock(),
                                show_bytes(&raw[..raw.len().min(300)])
                            ),
                        };
                        self.out.text(&block);
                    }
                    Format::Json => {
                        let o = json::Object::new()
                            .str("time", &Timestamp::now().iso())
                            .str("event", "message")
                            .str(
                                "dir",
                                if dir == Dir::Rx {
                                    "panel-to-receiver"
                                } else {
                                    "receiver-to-panel"
                                },
                            )
                            .str("peer", peer)
                            .str("hex", &hex::encode_upper(&raw));
                        let o = match &decoded {
                            Ok(d) => o.raw("message", &d.to_json()),
                            Err(e) => o.str("error", &e.to_string()),
                        };
                        self.out.json(&o.finish());
                    }
                }
            }
        }
    }

    /// Copy `from` → `to`, explaining complete frames on the way.
    fn pump(&self, mut from: TcpStream, mut to: TcpStream, dir: Dir, label: &str, peer: &str) {
        let _ = from.set_read_timeout(Some(self.idle));
        let _ = to.set_write_timeout(Some(Duration::from_secs(10)));
        let mut deframer = Deframer::new();
        let mut buf = [0u8; 4096];
        loop {
            match from.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    deframer.push(&buf[..n]);
                    while let Some(chunk) = deframer.next_chunk() {
                        self.explain(dir, label, peer, chunk);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        // Tear down both directions so the peer thread finishes too.
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    }

    fn relay(self: &Arc<Self>, client: TcpStream, addr: SocketAddr) {
        let peer = addr.to_string();
        let upstream = self
            .upstream
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "upstream did not resolve"))
            .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(10)));
        let upstream = match upstream {
            Ok(u) => u,
            Err(e) => {
                self.out.status(&format!(
                    "{peer}: cannot reach upstream {}: {e}",
                    self.upstream
                ));
                return;
            }
        };
        let _ = client.set_nodelay(true);
        let _ = upstream.set_nodelay(true);
        self.out.status(&format!(
            "+ {peer} connected; relaying to {}",
            self.upstream
        ));
        let (Ok(client2), Ok(upstream2)) = (client.try_clone(), upstream.try_clone()) else {
            return;
        };
        let back = Arc::clone(self);
        let peer2 = peer.clone();
        let returning = std::thread::Builder::new()
            .name("proxy-return".into())
            .stack_size(256 * 1024)
            .spawn(move || back.pump(upstream2, client2, Dir::Tx, "receiver→panel", &peer2));
        self.pump(client, upstream, Dir::Rx, "panel→receiver", &peer);
        if let Ok(handle) = returning {
            let _ = handle.join();
        }
        self.out.status(&format!("- {peer} disconnected"));
    }

    /// Accept panel connections forever.
    pub fn run(self: &Arc<Self>, listener: TcpListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let Ok(addr) = stream.peer_addr() else {
                continue;
            };
            if !net::allowed(&self.allow, addr.ip()) {
                self.log_rejection(addr, "not in --allow list");
                continue;
            }
            let key = net::limit_key(addr.ip());
            if let Err(why) = self.acquire(key) {
                self.log_rejection(addr, why);
                continue;
            }
            let proxy = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("proxy-conn".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    proxy.relay(stream, addr);
                    proxy.release(key);
                });
            if spawned.is_err() {
                self.release(key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Corrupt, wrap};
    use crate::log::testing::output;

    #[test]
    fn relays_bytes_unmodified_and_explains_both_directions() {
        // Fake upstream receiver: reads a frame, answers ACK.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let event = wrap(br#""SIA-DCS"0001L0#1234[#1234|Nri1/BA1001]"#, Corrupt::None);
        let ack = wrap(br#""ACK"0001L0#1234[]"#, Corrupt::None);
        let (event2, ack2) = (event.clone(), ack.clone());
        std::thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            let mut buf = vec![0u8; event2.len()];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(buf, event2);
            s.write_all(&ack2).unwrap();
        });

        let (out, log) = output(Format::Text);
        let proxy = Arc::new(Proxy::new(
            upstream_addr.to_string(),
            KeyRing::default(),
            out,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let p = Arc::clone(&proxy);
        std::thread::spawn(move || p.run(listener));

        let mut panel = TcpStream::connect(addr).unwrap();
        panel
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        panel.write_all(&event).unwrap();
        let mut buf = vec![0u8; ack.len()];
        panel.read_exact(&mut buf).unwrap();
        assert_eq!(buf, ack);
        drop(panel);
        for _ in 0..100 {
            if log.contents().contains("disconnected") {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let text = log.contents();
        assert!(
            text.contains(">> panel→receiver") && text.contains("Burglary Alarm"),
            "{text}"
        );
        assert!(
            text.contains("<< receiver→panel") && text.contains("ACK seq=0001"),
            "{text}"
        );
    }
}
