//! End-to-end tests driving the real binary.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_sia-dc09-dev-receiver");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Server {
    child: Child,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start the receiver and wait until it reports that it is listening.
fn start(extra: &[&str]) -> (Server, BufReader<std::process::ChildStdout>) {
    start_with(&[], extra)
}

/// `prefix` goes before the listener options (e.g. the `listen` subcommand).
fn start_with(prefix: &[&str], extra: &[&str]) -> (Server, BufReader<std::process::ChildStdout>) {
    // The port is picked by probing TCP only and released before the
    // receiver binds it (TCP and UDP), so another process can take it in
    // between. Try again with a fresh port if the receiver could not start.
    let mut last_error = String::new();
    for _ in 0..10 {
        let port = free_port();
        let mut child = Command::new(BIN)
            .args(prefix)
            .args(["--bind", "127.0.0.1", "--port", &port.to_string()])
            .args(extra)
            .env_remove("SIA_DC09_KEY")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        if line.contains("listening") {
            return (Server { child, port }, out);
        }
        let _ = child.kill();
        let mut stderr = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut stderr);
        }
        let _ = child.wait();
        last_error = format!("stdout: {line:?} stderr: {stderr:?}");
        assert!(
            stderr.contains("failed to bind"),
            "receiver did not start: {last_error}"
        );
    }
    panic!("receiver did not start after 10 attempts: {last_error}");
}

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .env_remove("SIA_DC09_KEY")
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
    )
}

#[test]
fn legacy_invocation_without_subcommand_still_acks() {
    // Exactly the flags documented for 0.1.x.
    let (server, _out) = start(&[
        "--reply",
        "ACK",
        "--key",
        "DEADBEEFCAFEBABEDEADBEEFCAFEBABE",
    ]);
    let mut c = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    c.write_all(b"\n5715002F\"ADM-CID\"0247R4F39L4F39#4F39[#4F39|3401 01 057]\r")
        .unwrap();
    let mut buf = [0u8; 128];
    let n = c.read(&mut buf).unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.contains("\"ACK\"0247R4F39L4F39#4F39[]"), "{reply}");
    assert!(reply.starts_with('\n') && reply.ends_with('\r'));
}

#[test]
fn send_and_listen_roundtrip_encrypted_with_json_output() {
    let key = "ascii:0123456789abcdef";
    let (server, mut out) = start_with(
        &["listen"],
        &["--reply", "auto", "--key", key, "--format", "json"],
    );
    let target = format!("127.0.0.1:{}", server.port);
    let (code, text) = run(&[
        "send", &target, "--key", key, "-a", "ABCD", "-e", "Nri2/FA7",
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains("ACK seq=0001 acct=ABCD (encrypted)"),
        "{text}"
    );

    let mut line = String::new();
    loop {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "server output ended");
        if line.contains("\"event\":\"message\"") {
            break;
        }
    }
    assert!(line.contains(r#""account":"ABCD""#), "{line}");
    assert!(
        line.contains(r#""code":"FA","address":"7","description":"Fire Alarm""#),
        "{line}"
    );
    assert!(line.contains(r#""reply":"ACK","accepted":true"#), "{line}");
    assert!(
        !line.contains("0123456789abcdef"),
        "key leaked into log: {line}"
    );

    // Wrong key: standard receiver answers DUH, sender exits 2.
    let (code, text) = run(&["send", &target, "--key", "ascii:XXXXXXXXXXXXXXXX"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("DUH"), "{text}");
}

#[test]
fn strict_mode_requires_account_keys_and_rejects_plaintext() {
    let (code, text) = run(&["--strict", "--bind", "127.0.0.1", "--port", "1"]);
    assert_eq!(code, 1);
    assert!(text.contains("--account-key"), "{text}");

    let (server, _out) = start(&["--strict", "--account-key", "1234=ascii:0123456789abcdef"]);
    let target = format!("127.0.0.1:{}", server.port);
    // Refused messages get no answer at all in strict mode.
    let (code, text) = run(&["send", &target, "-a", "1234", "--timeout", "0.5"]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("no reply"), "{text}");
    let (code, text) = run(&[
        "send",
        &target,
        "-a",
        "1234",
        "--key",
        "ascii:0123456789abcdef",
    ]);
    assert_eq!(code, 0, "{text}");
    // Replayed stale message (timestamp an hour old) is refused.
    let (code, text) = run(&[
        "send",
        &target,
        "-a",
        "1234",
        "--key",
        "ascii:0123456789abcdef",
        "--time-offset",
        "-3600",
        "--timeout",
        "0.5",
    ]);
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("no reply"), "{text}");
}

#[test]
fn decode_reports_problems_through_exit_code() {
    let (code, text) = run(&[
        "decode",
        r#"5715002F"ADM-CID"0247R4F39L4F39#4F39[#4F39|3401 01 057]"#,
    ]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Open/close by user"), "{text}");

    // Sample published by a reference implementation: length written in decimal.
    let (code, text) = run(&[
        "decode",
        r#"57150047"ADM-CID"0247R4F39L4F39#4F39[#4F39|3401 01 057]"#,
    ]);
    assert_eq!(code, 2);
    assert!(text.contains("length-decimal"), "{text}");

    let (code, text) = run(&[
        "decode",
        r#"00000047"ADM-CID"0247R4F39L4F39#4F39[#4F39|3401 01 057]"#,
    ]);
    assert_eq!(code, 2);
    assert!(text.contains("crc-mismatch"), "{text}");

    // Hex input and JSON output.
    let (code, text) = run(&["encode", "-t", "null", "-a", "77AA", "--no-timestamp"]);
    assert_eq!(code, 0);
    let hex = text
        .lines()
        .find_map(|l| l.strip_prefix("Hex  : "))
        .unwrap()
        .to_string();
    let (code, text) = run(&["decode", "--json", &hex]);
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains(r#""id":"NULL""#) && text.contains(r#""account":"77AA""#),
        "{text}"
    );
}

#[test]
fn bad_arguments_fail_cleanly_without_echoing_keys() {
    let (code, text) = run(&["--key", "SECRETSECRETSECRE!", "--port", "1"]);
    assert_eq!(code, 1);
    assert!(!text.contains("SECRETSECRET"), "{text}");
    let (code, text) = run(&["--reply", "MAYBE"]);
    assert_eq!(code, 1);
    assert!(text.contains("invalid reply mode"), "{text}");
    let (code, _) = run(&["--allow", "999.1.1.1"]);
    assert_eq!(code, 1);
    let (code, text) = run(&["codes", "BA"]);
    assert_eq!(code, 0);
    assert!(text.contains("Burglary Alarm"), "{text}");
}
