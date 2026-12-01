//! The sender side: transmit frames to a receiver like an alarm panel would
//! and check the reply.

use crate::decode::{self, Decoded, KeyRing, Window};
use crate::frame::{Diag, Message};
use crate::stream::{Chunk, Deframer};
use crate::timestamp::now_unix;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

enum Conn {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

/// A connection to a receiver.
pub struct Client {
    addr: SocketAddr,
    udp: bool,
    timeout: Duration,
    conn: Option<Conn>,
}

fn resolve(target: &str) -> io::Result<SocketAddr> {
    target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{target} did not resolve")))
}

impl Client {
    pub fn new(target: &str, udp: bool, timeout: Duration) -> io::Result<Client> {
        Ok(Client {
            addr: resolve(target)?,
            udp,
            timeout,
            conn: None,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn connect(&mut self) -> io::Result<&mut Conn> {
        if self.conn.is_none() {
            let conn = if self.udp {
                let local = if self.addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let sock = UdpSocket::bind(local)?;
                sock.connect(self.addr)?;
                Conn::Udp(sock)
            } else {
                let stream = TcpStream::connect_timeout(&self.addr, self.timeout)?;
                let _ = stream.set_nodelay(true);
                stream.set_write_timeout(Some(self.timeout))?;
                Conn::Tcp(stream)
            };
            self.conn = Some(conn);
        }
        Ok(self.conn.as_mut().expect("just set"))
    }

    /// Drop the current connection so the next exchange opens a new one.
    pub fn disconnect(&mut self) {
        self.conn = None;
    }

    /// Send one frame and wait for one reply frame. Returns the reply bytes
    /// between LF and CR, or `None` if nothing arrived before the timeout.
    pub fn exchange(&mut self, frame: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let timeout = self.timeout;
        let result = match self.connect()? {
            Conn::Tcp(stream) => exchange_tcp(stream, frame, timeout),
            Conn::Udp(sock) => exchange_udp(sock, frame, timeout),
        };
        if result.is_err() {
            self.conn = None;
        }
        result
    }
}

fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn exchange_tcp(
    stream: &mut TcpStream,
    frame: &[u8],
    timeout: Duration,
) -> io::Result<Option<Vec<u8>>> {
    stream.write_all(frame)?;
    let deadline = Instant::now() + timeout;
    let mut deframer = Deframer::new();
    let mut buf = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed by the receiver without a reply",
                ));
            }
            Ok(n) => {
                deframer.push(&buf[..n]);
                while let Some(chunk) = deframer.next_chunk() {
                    if let Chunk::Frame(raw) = chunk {
                        return Ok(Some(raw));
                    }
                }
            }
            Err(e) if timed_out(&e) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn exchange_udp(sock: &UdpSocket, frame: &[u8], timeout: Duration) -> io::Result<Option<Vec<u8>>> {
    sock.send(frame)?;
    sock.set_read_timeout(Some(timeout))?;
    let mut buf = [0u8; 8192];
    match sock.recv(&mut buf) {
        Ok(n) => {
            let mut deframer = Deframer::new();
            deframer.push(&buf[..n]);
            while let Some(chunk) = deframer.next_chunk() {
                if let Chunk::Frame(raw) = chunk {
                    return Ok(Some(raw));
                }
            }
            Ok(None)
        }
        Err(e) if timed_out(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Decode a reply and judge it the way a careful panel would: besides the
/// frame's own diagnostics, check that it actually answers `sent`.
pub fn check_reply(
    sent: &Message,
    sent_encrypted: bool,
    reply_raw: &[u8],
    keys: &KeyRing,
) -> Result<(Decoded, Vec<Diag>), crate::frame::FrameError> {
    let d = decode::decode(reply_raw, keys, Some(now_unix()), Window::default())?;
    let mut problems = Vec::new();
    let f = &d.frame;
    if !f.is_reply() {
        problems.push(Diag::error(
            "reply-id",
            format!("{:?} is not a reply token (ACK/NAK/DUH/RSP)", f.id),
        ));
    }
    if f.id != "NAK" {
        if f.seq != sent.seq {
            problems.push(Diag::error(
                "reply-seq",
                format!(
                    "reply sequence {} does not match sent sequence {}",
                    f.seq, sent.seq
                ),
            ));
        }
        if f.account != sent.account {
            problems.push(Diag::warning(
                "reply-account",
                format!(
                    "reply account {:?} differs from sent account {:?}",
                    f.account.as_deref().unwrap_or("-"),
                    sent.account.as_deref().unwrap_or("-")
                ),
            ));
        }
        if f.receiver != sent.receiver || f.prefix != sent.prefix {
            problems.push(Diag::warning(
                "reply-routing",
                "reply does not echo the receiver/prefix fields that were sent",
            ));
        }
        if sent_encrypted && !f.encrypted {
            problems.push(Diag::warning(
                "reply-not-encrypted",
                "the message was encrypted but the reply is not — it is unauthenticated",
            ));
        }
    }
    Ok((d, problems))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Corrupt, Data, wrap};
    use std::net::TcpListener;

    fn sent() -> Message {
        Message {
            id: "SIA-DCS".into(),
            seq: "0007".into(),
            receiver: None,
            prefix: Some("0".into()),
            account: Some("1234".into()),
            data: Data::default(),
        }
    }

    fn inner(f: &[u8]) -> &[u8] {
        &f[1..f.len() - 1]
    }

    #[test]
    fn check_reply_matches_and_mismatches() {
        let good = wrap(br#""ACK"0007L0#1234[]"#, Corrupt::None);
        let (d, problems) = check_reply(&sent(), false, inner(&good), &KeyRing::default()).unwrap();
        assert!(
            problems.is_empty() && d.diags.is_empty(),
            "{problems:?} {:?}",
            d.diags
        );

        let wrong = wrap(br#""ACK"0008R1L0#9999[]"#, Corrupt::None);
        let (_, problems) = check_reply(&sent(), true, inner(&wrong), &KeyRing::default()).unwrap();
        let codes: Vec<_> = problems.iter().map(|p| p.code).collect();
        assert_eq!(
            codes,
            [
                "reply-seq",
                "reply-account",
                "reply-routing",
                "reply-not-encrypted"
            ]
        );

        let odd = wrap(br#""SIA-DCS"0007L0#1234[]"#, Corrupt::None);
        let (_, problems) = check_reply(&sent(), false, inner(&odd), &KeyRing::default()).unwrap();
        assert_eq!(problems[0].code, "reply-id");
    }

    #[test]
    fn tcp_exchange_timeout_and_reply() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            // First frame: answer in two pieces. Second: stay silent.
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"\nABCD").unwrap();
            std::thread::sleep(Duration::from_millis(30));
            s.write_all(b"EF\r").unwrap();
            let _ = s.read(&mut buf).unwrap();
            std::thread::sleep(Duration::from_millis(500));
        });
        let mut c = Client::new(&addr.to_string(), false, Duration::from_millis(200)).unwrap();
        assert_eq!(
            c.exchange(b"\nx\r").unwrap().as_deref(),
            Some(&b"ABCDEF"[..])
        );
        assert_eq!(c.exchange(b"\ny\r").unwrap(), None);
    }

    #[test]
    fn udp_exchange() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (_, peer) = server.recv_from(&mut buf).unwrap();
            server.send_to(b"\nREPLY\r", peer).unwrap();
        });
        let mut c = Client::new(&addr.to_string(), true, Duration::from_secs(2)).unwrap();
        assert_eq!(
            c.exchange(b"\nx\r").unwrap().as_deref(),
            Some(&b"REPLY"[..])
        );
    }
}
