#[cfg(feature = "console")]
mod console;

use clap::{Args, Parser, Subcommand, ValueEnum};
use sia_dc09::client::{Client, check_reply};
use sia_dc09::crypto::{self, Key};
use sia_dc09::decode::{self, KeyRing, ReplyKind, Window, show, show_bytes};
use sia_dc09::frame::{Corrupt, Data, Encryption, Message};
use sia_dc09::log::{self, Format, Output};
use sia_dc09::net::IpNet;
use sia_dc09::proxy::Proxy;
use sia_dc09::server::{Config, Faults, Limits, Policy, Receiver, ReplyMode};
use sia_dc09::stream::trim_delimiters;
use sia_dc09::timestamp::{Timestamp, now_unix};
use sia_dc09::{codes, frame};
use std::io::{BufRead, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

const PID_FILE: &str = "/var/run/sia-dc09-dev-receiver.pid";
const LOG_FILE: &str = "/var/log/sia-dc09-dev-receiver.log";

#[derive(Parser)]
#[command(
    name = "sia-dc09-dev-receiver",
    version,
    about = "SIA DC-09 debug and development toolkit",
    long_about = "SIA DC-09 debug and development toolkit.\n\n\
        Run without a subcommand to start the receiver (same as `listen`).\n\
        This is a development aid, not a certified alarm receiver.",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,

    #[command(flatten)]
    listen: ListenArgs,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the receiver: accept, explain and answer DC-09 messages (default)
    Listen(ListenArgs),
    /// Act as an alarm panel: send an event or heartbeat and check the reply
    Send(SendArgs),
    /// Build a frame and print it without sending
    Encode(EncodeArgs),
    /// Explain frames given as arguments or on stdin (text, hex or capture lines)
    Decode(DecodeArgs),
    /// Relay between a panel and its real receiver, explaining both directions
    Proxy(ProxyArgs),
    /// Re-send frames from a capture file
    Replay(ReplayArgs),
    /// Look up SIA and Contact ID event codes
    Codes(CodesArgs),
    /// Interactive console: play the alarm panel and see what the
    /// monitoring station (and anyone on the wire) sees
    #[cfg(feature = "console")]
    Console(ConsoleArgs),
}

#[derive(Args, Clone)]
struct KeyArgs {
    /// AES key: 32/48/64 hex digits, or 16/24/32 characters with an
    /// `ascii:` prefix. Repeat to try several. Prefer --key-file or the
    /// environment variable: command lines are visible to other local users
    #[arg(
        short,
        long,
        env = "SIA_DC09_KEY",
        hide_env_values = true,
        value_name = "KEY"
    )]
    key: Vec<String>,

    /// Read keys from a file, one per line (`KEY` or `ACCOUNT=KEY`; # comments)
    #[arg(long, value_name = "PATH")]
    key_file: Option<PathBuf>,

    /// Key for one account, tried first for that account (ACCOUNT=KEY)
    #[arg(long, value_name = "ACCOUNT=KEY")]
    account_key: Vec<String>,

    /// Extra AES-CBC IV to try (32 hex digits). The standard IV is all
    /// zeros and is always tried; this is for non-standard devices
    #[arg(long, value_name = "HEX")]
    iv: Option<String>,
}

#[derive(Args, Clone)]
struct OutputArgs {
    /// Output format
    #[arg(long, value_enum, default_value_t = FormatArg::Text)]
    format: FormatArg,

    /// Show every header field and the raw frame
    #[arg(short, long)]
    verbose: bool,

    /// Append every raw frame (both directions) to this file as JSON lines
    #[arg(long, value_name = "PATH")]
    capture: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum FormatArg {
    Text,
    Json,
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum Transport {
    Tcp,
    Udp,
    Both,
}

#[derive(Clone, Copy, ValueEnum)]
enum CorruptArg {
    Crc,
    Length,
}

impl From<CorruptArg> for Corrupt {
    fn from(c: CorruptArg) -> Corrupt {
        match c {
            CorruptArg::Crc => Corrupt::Crc,
            CorruptArg::Length => Corrupt::Length,
        }
    }
}

#[derive(Args, Clone)]
struct ListenArgs {
    /// Port to listen on
    #[arg(short, long, default_value_t = 1111)]
    port: u16,

    /// Address to bind to (use 127.0.0.1 to accept local connections only)
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// Transports to listen on
    #[arg(long, value_enum, default_value_t = Transport::Both)]
    transport: Transport,

    /// Reply mode: ACK, NAK or DUH (always that answer), AUTO (behave like
    /// a standard receiver) or NONE (never answer)
    #[arg(short, long, default_value = "ACK")]
    reply: String,

    /// Idle TCP connection timeout in seconds (0 = no timeout)
    #[arg(short, long, default_value_t = 60)]
    idle: u64,

    #[command(flatten)]
    keys: KeyArgs,

    #[command(flatten)]
    output: OutputArgs,

    /// Only accept peers from this address or CIDR range (repeatable)
    #[arg(long, value_name = "IP[/LEN]")]
    allow: Vec<String>,

    /// Hardened mode: requires --account-key; only encrypted messages from
    /// configured accounts with a valid timestamp are acknowledged, only
    /// the standard encryption layout is accepted, and anything refused
    /// gets no answer at all (implies --reply AUTO)
    #[arg(long)]
    strict: bool,

    /// With --strict: accept encrypted messages whose pad bytes are not
    /// printable characters. Needed for panels that pad with random bytes,
    /// but makes some messages alterable by someone without the key
    /// (see SECURITY.md)
    #[arg(long, requires = "strict")]
    allow_binary_pad: bool,

    /// Reject unencrypted messages
    #[arg(long)]
    require_encryption: bool,

    /// Reject accounts without an --account-key
    #[arg(long)]
    known_accounts_only: bool,

    /// Do not compare message timestamps with the local clock
    #[arg(long, conflicts_with = "strict")]
    no_time_check: bool,

    /// Accepted timestamp window: seconds in the past
    #[arg(long, default_value_t = 40, value_name = "SECS")]
    window_past: u32,

    /// Accepted timestamp window: seconds in the future
    #[arg(long, default_value_t = 20, value_name = "SECS")]
    window_future: u32,

    /// Warn when an account that has reported goes silent for this long
    #[arg(long, value_name = "SECS")]
    supervision: Option<u64>,

    /// Run this program for every accepted message (no shell; details in
    /// SIA_* environment variables, JSON on stdin)
    #[arg(long, value_name = "PROGRAM")]
    exec: Option<PathBuf>,

    /// Fault injection: delay every reply by this many milliseconds
    #[arg(long, default_value_t = 0, value_name = "MS")]
    reply_delay: u64,

    /// Fault injection: withhold every Nth reply
    #[arg(long, default_value_t = 0, value_name = "N")]
    drop_every: u64,

    /// Fault injection: send replies with a wrong CRC or length field
    #[arg(long, value_enum, value_name = "FIELD")]
    corrupt_reply: Option<CorruptArg>,

    /// Maximum simultaneous TCP connections
    #[arg(long, default_value_t = 64)]
    max_connections: usize,

    /// Maximum simultaneous TCP connections from one address
    #[arg(long, default_value_t = 8)]
    max_connections_per_ip: usize,

    /// Run as a background daemon (Unix only)
    #[arg(short, long)]
    daemon: bool,

    /// PID file path (daemon mode)
    #[arg(long, default_value = PID_FILE)]
    pid_file: PathBuf,

    /// Log file path (daemon mode; foreground logs to stdout)
    #[arg(short, long, default_value = LOG_FILE)]
    log_file: PathBuf,
}

#[derive(Args, Clone)]
struct MessageArgs {
    /// Account number (3-16 hex digits)
    #[arg(short, long, default_value = "1234")]
    account: String,

    /// Message type: sia (SIA-DCS), cid (ADM-CID), null (supervision
    /// heartbeat), or any other literal ID token
    #[arg(short = 't', long = "type", default_value = "sia")]
    kind: String,

    /// Event data placed after `#account|`, e.g. "Nri1/BA1001" for SIA or
    /// "1130 01 005" for Contact ID [default: a test report]
    #[arg(short, long)]
    event: Option<String>,

    /// Complete content of the data block, replacing `#account|event`
    #[arg(long, conflicts_with = "event")]
    body: Option<String>,

    /// Extended data block, e.g. M0026B9E4268B (repeatable)
    #[arg(short, long)]
    xdata: Vec<String>,

    /// Sequence number (0-9999)
    #[arg(short, long, default_value_t = 1)]
    seq: u16,

    /// Receiver number (hex digits after R; omitted by default)
    #[arg(long)]
    receiver: Option<String>,

    /// Account prefix (hex digits after L)
    #[arg(long, default_value = "0")]
    prefix: String,

    /// Leave out the timestamp
    #[arg(long)]
    no_timestamp: bool,

    /// Shift the timestamp by this many seconds (test clock-skew handling)
    #[arg(
        long,
        default_value_t = 0,
        allow_hyphen_values = true,
        value_name = "SECS"
    )]
    time_offset: i64,

    /// Send unencrypted even though a key was given
    #[arg(long)]
    plain: bool,

    /// Deliberately break the CRC or length field
    #[arg(long, value_enum, value_name = "FIELD")]
    corrupt: Option<CorruptArg>,

    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args, Clone)]
struct SendArgs {
    /// Receiver to send to
    #[arg(default_value = "127.0.0.1:1111", value_name = "HOST:PORT")]
    target: String,

    /// Use UDP instead of TCP
    #[arg(short, long)]
    udp: bool,

    #[command(flatten)]
    message: MessageArgs,

    /// Number of messages to send (sequence number increments)
    #[arg(short = 'n', long, default_value_t = 1)]
    count: u32,

    /// Seconds between messages when --count > 1
    #[arg(long, default_value_t = 1.0, value_name = "SECS")]
    interval: f64,

    /// Seconds to wait for a reply
    #[arg(long, default_value_t = 5.0, value_name = "SECS")]
    timeout: f64,

    /// Retransmissions of an unanswered message
    #[arg(long, default_value_t = 0)]
    retries: u32,

    /// Open a new TCP connection for every message
    #[arg(long)]
    reconnect: bool,

    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Args, Clone)]
struct EncodeArgs {
    #[command(flatten)]
    message: MessageArgs,

    /// Write the raw frame bytes to stdout instead of a description
    #[arg(long)]
    raw: bool,
}

#[derive(Args, Clone)]
struct DecodeArgs {
    /// Frames to decode; read from stdin (one per line) when omitted
    frames: Vec<String>,

    /// Treat input as hex even if it does not look like it
    #[arg(long)]
    hex: bool,

    /// Compare timestamps with the current time (off by default, since
    /// decoded frames are usually old)
    #[arg(long)]
    check_time: bool,

    /// Output one JSON object per frame
    #[arg(long)]
    json: bool,

    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args, Clone)]
struct ProxyArgs {
    /// Real receiver to forward to
    #[arg(value_name = "UPSTREAM_HOST:PORT")]
    upstream: String,

    /// Port the panel connects to
    #[arg(short, long, default_value_t = 1111)]
    port: u16,

    /// Address to bind to
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    /// Only accept panels from this address or CIDR range (repeatable)
    #[arg(long, value_name = "IP[/LEN]")]
    allow: Vec<String>,

    #[command(flatten)]
    keys: KeyArgs,

    #[command(flatten)]
    output: OutputArgs,
}

#[derive(Args, Clone)]
struct ReplayArgs {
    /// Capture file written with --capture
    file: PathBuf,

    /// Receiver to send to
    #[arg(default_value = "127.0.0.1:1111", value_name = "HOST:PORT")]
    target: String,

    /// Use UDP instead of TCP
    #[arg(short, long)]
    udp: bool,

    /// Rebuild each message with the current time (needs the key for
    /// encrypted captures); otherwise frames are sent byte-for-byte
    #[arg(long)]
    retime: bool,

    /// Seconds between frames
    #[arg(long, default_value_t = 0.2, value_name = "SECS")]
    interval: f64,

    /// Seconds to wait for each reply
    #[arg(long, default_value_t = 5.0, value_name = "SECS")]
    timeout: f64,

    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args, Clone)]
struct CodesArgs {
    /// Code (e.g. BA or 130) or text to search for; lists everything if omitted
    query: Option<String>,
}

#[cfg(feature = "console")]
#[derive(Args, Clone)]
struct ConsoleArgs {
    /// Receiver to report to; omit to start a built-in station on loopback
    #[arg(value_name = "HOST:PORT")]
    target: Option<String>,

    /// Station mode: listen for a real panel on [ADDR:]PORT (TCP and UDP)
    /// and show what the monitoring station sees. A bare port listens on
    /// every interface.
    #[arg(short, long, value_name = "[ADDR:]PORT", conflicts_with = "target")]
    listen: Option<String>,

    /// Use UDP instead of TCP (toggle with t)
    #[arg(short, long)]
    udp: bool,

    /// Account number (3-16 hex digits)
    #[arg(short, long, default_value = "1234")]
    account: String,

    /// Account prefix (hex digits after L)
    #[arg(long, default_value = "0")]
    prefix: String,

    /// Receiver number (hex digits after R; omitted by default)
    #[arg(long)]
    receiver: Option<String>,

    /// Built-in station's answer: AUTO, ACK, NAK, DUH, SILENT or FLAKY
    /// (cycle with r)
    #[arg(short, long, default_value = "AUTO")]
    reply: String,

    /// Send a NULL heartbeat every SECS seconds (toggle with h)
    #[arg(long, value_name = "SECS")]
    heartbeat: Option<u64>,

    /// Start in Contact ID (ADM-CID) format instead of SIA (toggle with m)
    #[arg(long)]
    cid: bool,

    /// Seconds to wait for a reply
    #[arg(long, default_value_t = 5.0, value_name = "SECS")]
    timeout: f64,

    #[command(flatten)]
    keys: KeyArgs,
}

#[cfg(feature = "console")]
fn console_cmd(args: ConsoleArgs) -> Res<ExitCode> {
    let hex = |what: &str, s: &str, max: usize| -> Res<()> {
        if s.is_empty() || s.len() > max || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Err(format!("{what} must be 1-{max} hex digits"))
        } else {
            Ok(())
        }
    };
    hex("--account", &args.account, 16)?;
    if args.account.len() < 3 {
        return Err("--account must be 3-16 hex digits".into());
    }
    hex("--prefix", &args.prefix, 6)?;
    if let Some(r) = &args.receiver {
        hex("--receiver", r, 6)?;
    }
    if args.heartbeat == Some(0) {
        return Err("--heartbeat must be at least 1 second".into());
    }
    let listen = match args.listen.as_deref() {
        None => None,
        Some(spec) => Some(match spec.parse::<u16>() {
            Ok(port) => bind_addr("0.0.0.0", port),
            Err(_) => spec
                .parse::<std::net::SocketAddr>()
                .map_err(|_| format!("--listen {spec:?}: expected PORT or ADDR:PORT"))?
                .to_string(),
        }),
    };
    console::run(console::Settings {
        target: args.target,
        udp: args.udp,
        account: args.account,
        prefix: args.prefix,
        receiver: args.receiver,
        keys: args.keys.ring()?,
        timeout: secs(args.timeout, "--timeout")?,
        station_mode: args.reply,
        heartbeat: args.heartbeat.map(Duration::from_secs),
        cid: args.cid,
        listen,
    })?;
    Ok(ExitCode::SUCCESS)
}

type Res<T> = Result<T, String>;

fn secs(value: f64, what: &str) -> Res<Duration> {
    if value.is_finite() && (0.0..=86_400.0).contains(&value) {
        Ok(Duration::from_secs_f64(value))
    } else {
        Err(format!("{what} must be between 0 and 86400 seconds"))
    }
}

impl KeyArgs {
    fn account_key(spec: &str, origin: &str) -> Res<(String, Key)> {
        let (acct, key) = spec
            .split_once('=')
            .ok_or_else(|| format!("{origin}: expected ACCOUNT=KEY"))?;
        let acct = acct.trim();
        if acct.is_empty() || acct.len() > 16 || !acct.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("{origin}: account must be 1-16 hex digits"));
        }
        // Never echo the key text in an error message.
        let key = crypto::parse_key(key.trim())
            .map_err(|e| format!("{origin}: {e}"))?
            .with_label(format!("account {acct} key"));
        Ok((acct.to_string(), key))
    }

    fn ring(&self) -> Res<KeyRing> {
        self.ring_checked(false)
    }

    /// `strict`: refuse a key file that other users can read.
    fn ring_checked(&self, strict: bool) -> Res<KeyRing> {
        #[cfg(not(unix))]
        let _ = strict; // file permission bits are only checked on Unix
        let mut ring = KeyRing::default();
        let mut add_global = |text: &str, origin: String| -> Res<()> {
            let candidates = crypto::key_candidates(text).map_err(|e| format!("{origin}: {e}"))?;
            for k in candidates {
                ring.keys.push(k.with_label(origin.clone()));
            }
            Ok(())
        };
        for (i, k) in self.key.iter().enumerate() {
            add_global(k, format!("key {}", i + 1))?;
        }
        let mut file_accounts = Vec::new();
        if let Some(path) = &self.key_file {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read key file {}: {e}", path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.permissions().mode() & 0o077 != 0 {
                        if strict {
                            return Err(format!(
                                "key file {} is accessible to other users; chmod 600 it (required by --strict)",
                                path.display()
                            ));
                        }
                        eprintln!(
                            "warning: key file {} is readable by other users; chmod 600 it",
                            path.display()
                        );
                    }
                }
            }
            for (n, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let origin = format!("{} line {}", path.display(), n + 1);
                if line.contains('=') {
                    file_accounts.push(Self::account_key(line, &origin)?);
                } else {
                    add_global(line, origin)?;
                }
            }
        }
        for spec in &self.account_key {
            ring.accounts
                .push(Self::account_key(spec, "--account-key")?);
        }
        ring.accounts.extend(file_accounts);
        if let Some(iv) = &self.iv {
            ring.iv = crypto::parse_iv(iv)?;
        }
        Ok(ring)
    }
}

impl OutputArgs {
    fn output(&self) -> Res<Output> {
        let format = match self.format {
            FormatArg::Text => Format::Text,
            FormatArg::Json => Format::Json,
        };
        let out = Output::stdout(format, self.verbose);
        match &self.capture {
            Some(path) => out
                .with_capture(path)
                .map_err(|e| format!("cannot open capture file {}: {e}", path.display())),
            None => Ok(out),
        }
    }
}

fn parse_allow(list: &[String]) -> Res<Vec<IpNet>> {
    list.iter().map(|s| IpNet::parse(s)).collect()
}

fn parse_reply(s: &str) -> Res<ReplyMode> {
    Ok(match s.to_ascii_uppercase().as_str() {
        "ACK" => ReplyMode::Fixed(ReplyKind::Ack),
        "NAK" => ReplyMode::Fixed(ReplyKind::Nak),
        "DUH" => ReplyMode::Fixed(ReplyKind::Duh),
        "AUTO" => ReplyMode::Auto,
        "NONE" | "SILENT" => ReplyMode::Silent,
        _ => {
            return Err(format!(
                "invalid reply mode {s:?}: use ACK, NAK, DUH, AUTO or NONE"
            ));
        }
    })
}

fn bind_addr(bind: &str, port: u16) -> String {
    if bind.contains(':') && !bind.starts_with('[') {
        format!("[{bind}]:{port}")
    } else {
        format!("{bind}:{port}")
    }
}

#[cfg(unix)]
mod daemon {
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::path::Path;
    use std::time::Duration;

    fn alive(pid: i32) -> bool {
        // SAFETY: kill with signal 0 only checks for existence.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Is `pid` an instance of this program? Checked via /proc so that a
    /// stale or tampered PID file can never make us signal an unrelated
    /// process. Where /proc is unavailable the answer is "no".
    fn is_our_process(pid: i32) -> bool {
        let ours = std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok());
        let theirs = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
        match (ours, theirs) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }

    /// Stop a previous instance recorded in the PID file, if it really is one.
    pub fn stop_previous(pid_file: &Path) -> Result<(), String> {
        let Some(pid) = std::fs::read_to_string(pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|p| *p > 1)
        else {
            return Ok(());
        };
        if !alive(pid) {
            return Ok(());
        }
        if !is_our_process(pid) {
            return Err(format!(
                "PID file {} names running process {pid}, which is not this program; \
                 refusing to signal it. Remove the PID file if it is stale.",
                pid_file.display()
            ));
        }
        println!("Receiver already running (PID {pid}), restarting...");
        // SAFETY: pid was verified above to be a live instance of this binary.
        unsafe { libc::kill(pid, libc::SIGTERM) };
        for _ in 0..50 {
            if !alive(pid) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(format!("previous instance (PID {pid}) did not exit"))
    }

    /// Detach from the terminal. Must be called before any thread is started.
    /// `log` becomes stdout/stderr of the daemon.
    pub fn detach(pid_file: &Path, log: File) -> Result<(), String> {
        // SAFETY: the process is still single-threaded here, so fork is safe;
        // the child only continues normal execution.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err("fork() failed".into());
        }
        if pid > 0 {
            println!("Daemonized with PID {pid}");
            if let Err(e) = write_pid_file(pid_file, pid) {
                eprintln!(
                    "warning: could not write PID file {}: {e}",
                    pid_file.display()
                );
            }
            std::process::exit(0);
        }
        let devnull = File::open("/dev/null").map_err(|e| format!("/dev/null: {e}"))?;
        // SAFETY: plain descriptor plumbing on descriptors we own.
        unsafe {
            libc::setsid();
            // Files the daemon creates later are not group/world writable,
            // whatever umask the caller had.
            libc::umask(0o027);
            libc::dup2(devnull.as_raw_fd(), 0);
            libc::dup2(log.as_raw_fd(), 1);
            libc::dup2(log.as_raw_fd(), 2);
        }
        Ok(())
    }

    fn write_pid_file(path: &Path, pid: i32) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        // Replace rather than follow whatever is at the path, so a planted
        // symlink cannot redirect the write.
        let _ = std::fs::remove_file(path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        writeln!(f, "{pid}")
    }

    /// Let one-shot commands die quietly when their output pipe closes
    /// (`… codes | head`) instead of panicking on a failed print. Never used
    /// for the long-running network commands, which must survive EPIPE.
    pub fn default_sigpipe() {
        // SAFETY: resetting a signal disposition to its default is always sound.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }

    pub fn is_root() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
}

fn listen(args: ListenArgs) -> Res<ExitCode> {
    let mut keys = args.keys.ring_checked(args.strict)?;
    let mut reply = parse_reply(&args.reply)?;
    let mut policy = Policy {
        require_encryption: args.require_encryption,
        known_accounts_only: args.known_accounts_only,
        silent_reject: false,
    };
    if args.strict {
        if keys.accounts.is_empty() {
            return Err("--strict needs at least one --account-key ACCOUNT=KEY (or ACCOUNT=KEY lines in --key-file)".into());
        }
        policy = Policy {
            require_encryption: true,
            known_accounts_only: true,
            silent_reject: true,
        };
        keys.standard_only = true;
        keys.binary_pad = args.allow_binary_pad;
        // Global keys would let any account use them; strict mode binds
        // each account to its own key.
        keys.keys.clear();
        reply = ReplyMode::Auto;
    }
    if policy.known_accounts_only && keys.accounts.is_empty() {
        return Err("--known-accounts-only needs at least one --account-key".into());
    }
    let allow = parse_allow(&args.allow)?;
    if args.max_connections == 0 || args.max_connections_per_ip == 0 {
        return Err("connection limits must be at least 1".into());
    }
    let cfg = Config {
        reply,
        keys,
        window: Window {
            past: args.window_past as i64,
            future: args.window_future as i64,
        },
        check_time: !args.no_time_check,
        faults: Faults {
            delay: Duration::from_millis(args.reply_delay.min(600_000)),
            drop_every: args.drop_every,
            corrupt: args.corrupt_reply.map(Into::into).unwrap_or_default(),
        },
        policy,
        limits: Limits {
            max_connections: args.max_connections,
            max_connections_per_ip: args.max_connections_per_ip,
            idle: Duration::from_secs(args.idle),
            // In hardened mode an unauthenticated peer must not be able to
            // fill the disk through the log.
            reject_log_rate: args.strict.then_some(2),
            ..Limits::default()
        },
        allow,
        supervision: args.supervision.map(Duration::from_secs),
        exec: args.exec.clone(),
        observer: None,
    };

    #[cfg(unix)]
    if args.daemon {
        daemon::stop_previous(&args.pid_file)?;
    }
    #[cfg(not(unix))]
    if args.daemon {
        return Err("--daemon is only supported on Unix-like platforms".into());
    }

    // Bind before detaching so that failures are reported to the caller.
    let addr = bind_addr(&args.bind, args.port);
    let tcp = match args.transport {
        Transport::Tcp | Transport::Both => {
            Some(TcpListener::bind(&addr).map_err(|e| format!("failed to bind tcp {addr}: {e}"))?)
        }
        Transport::Udp => None,
    };
    let udp = match args.transport {
        Transport::Udp | Transport::Both => {
            Some(UdpSocket::bind(&addr).map_err(|e| format!("failed to bind udp {addr}: {e}"))?)
        }
        Transport::Tcp => None,
    };
    let out = args.output.output()?;

    #[cfg(unix)]
    {
        if daemon::is_root() {
            eprintln!(
                "warning: running as root is not needed for ports above 1023; use an unprivileged user"
            );
        }
        if args.daemon {
            let log = log::open_private_append(&args.log_file)
                .map_err(|e| format!("cannot open log file {}: {e}", args.log_file.display()))?;
            daemon::detach(&args.pid_file, log)?;
        }
    }

    let loopback = args
        .bind
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback());
    let rx = Arc::new(Receiver::new(cfg, out));
    rx.out.status(&format!(
        "SIA DC-09 receiver listening on {addr} ({}; reply={}; idle={}s{})",
        match args.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Both => "tcp+udp",
        },
        if args.strict { "AUTO" } else { &args.reply },
        args.idle,
        if args.strict { "; strict" } else { "" },
    ));
    if !args.strict && !loopback && rx.cfg.allow.is_empty() {
        rx.out.status(
            "note: accepting messages from any host without authentication — fine for a test bench; \
             see --allow, --strict and SECURITY.md before exposing this to an untrusted network",
        );
    }

    let mut threads = Vec::new();
    if let Some(socket) = udp {
        let rx = Arc::clone(&rx);
        threads.push(std::thread::spawn(move || rx.run_udp(socket)));
    }
    if rx.cfg.supervision.is_some() {
        let rx = Arc::clone(&rx);
        threads.push(std::thread::spawn(move || rx.run_watchdog()));
    }
    match tcp {
        Some(listener) => rx.run_tcp(listener),
        None => {
            for t in threads {
                let _ = t.join();
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A message plus how to put it on the wire.
struct Outgoing {
    message: Message,
    key: Option<Key>,
    corrupt: Corrupt,
    keys: KeyRing,
}

impl Outgoing {
    fn frame(&self) -> Vec<u8> {
        let enc = self.key.as_ref().map(|k| Encryption {
            key: &k.bytes,
            pad: None,
        });
        self.message.encode(enc.as_ref(), self.corrupt)
    }

    fn stamp(&mut self, offset: i64) {
        self.message.data.timestamp = Some(Timestamp::from_unix(now_unix() + offset).to_string());
    }
}

fn build_outgoing(args: &MessageArgs) -> Res<Outgoing> {
    let keys = args.keys.ring()?;
    let (id, default_event) = match args.kind.to_ascii_lowercase().as_str() {
        "sia" | "sia-dcs" => ("SIA-DCS".to_string(), Some("Nri0/RP0000")),
        "cid" | "adm-cid" => ("ADM-CID".to_string(), Some("1602 00 000")),
        "null" => ("NULL".to_string(), None),
        _ => (args.kind.clone(), None),
    };
    let clean = |what: &str, s: &str| -> Res<()> {
        if s.bytes().all(|b| (0x20..0x7F).contains(&b)) {
            Ok(())
        } else {
            Err(format!("{what} must be printable ASCII"))
        }
    };
    clean("--type", &id)?;
    clean("--account", &args.account)?;
    if args.seq > 9999 {
        return Err("--seq must be 0-9999".into());
    }
    let body = match (&args.body, &args.event, default_event) {
        (Some(body), _, _) => body.clone(),
        (None, Some(event), _) => format!("#{}|{event}", args.account),
        (None, None, Some(event)) => format!("#{}|{event}", args.account),
        (None, None, None) => String::new(),
    };
    clean("event data", &body)?;
    for x in &args.xdata {
        clean("--xdata", x)?;
    }
    let key = if args.plain {
        None
    } else {
        keys.candidates(Some(&args.account))
            .first()
            .map(|k| (*k).clone())
    };
    let mut out = Outgoing {
        message: Message {
            id,
            seq: format!("{:04}", args.seq),
            receiver: args.receiver.clone(),
            prefix: Some(args.prefix.clone()),
            account: Some(args.account.clone()),
            data: Data {
                body,
                xdata: args.xdata.clone(),
                timestamp: None,
            },
        },
        key,
        corrupt: args.corrupt.map(Into::into).unwrap_or_default(),
        keys,
    };
    if !args.no_timestamp {
        out.stamp(args.time_offset);
    } else if out.key.is_some() {
        eprintln!("note: sending an encrypted message without a timestamp violates the standard");
    }
    Ok(out)
}

fn encode(args: EncodeArgs) -> Res<ExitCode> {
    let out = build_outgoing(&args.message)?;
    let frame = out.frame();
    if args.raw {
        std::io::stdout()
            .write_all(&frame)
            .map_err(|e| e.to_string())?;
        return Ok(ExitCode::SUCCESS);
    }
    println!("Text : {}", show_bytes(&frame));
    println!("Hex  : {}", hex::encode_upper(&frame));
    if let Ok(d) = decode::decode(
        &frame[1..frame.len() - 1],
        &out.keys,
        None,
        Window::default(),
    ) {
        print!("{}", d.render_text("  ", true));
    }
    Ok(ExitCode::SUCCESS)
}

/// Print a reply (or its absence); returns true if it is a clean ACK.
fn report_reply(out: &Output, sent: &Outgoing, reply: Option<Vec<u8>>, peer: &str) -> bool {
    let Some(raw) = reply else {
        out.status("<< no reply before the timeout");
        return false;
    };
    let mut wire = vec![frame::LF];
    wire.extend_from_slice(&raw);
    wire.push(frame::CR);
    out.capture(log::Dir::Rx, "reply", peer, &wire);
    match check_reply(&sent.message, sent.key.is_some(), &raw, &sent.keys) {
        Ok((d, problems)) => {
            let mut block = format!("{} << {}\n", log::clock(), d.headline());
            if out.verbose {
                block.push_str(&format!("     Raw       : {}\n", show_bytes(&raw)));
            }
            block.push_str(&d.render_text("     ", out.verbose));
            for p in &problems {
                block.push_str(&format!(
                    "     ! {}: {} [{}]\n",
                    p.severity, p.message, p.code
                ));
            }
            out.text(&block);
            let ok = d.frame.id == "ACK"
                && !d.has_errors()
                && problems
                    .iter()
                    .all(|p| p.severity != frame::Severity::Error);
            out.json(
                &sia_dc09::json::Object::new()
                    .str("event", "reply")
                    .bool("ok", ok)
                    .raw("message", &d.to_json())
                    .finish(),
            );
            ok
        }
        Err(e) => {
            out.status(&format!("<< unparseable reply: {e}: {}", show_bytes(&raw)));
            false
        }
    }
}

fn send(args: SendArgs) -> Res<ExitCode> {
    let mut outgoing = build_outgoing(&args.message)?;
    let out = args.output.output()?;
    let timeout = secs(args.timeout, "--timeout")?;
    let interval = secs(args.interval, "--interval")?;
    let mut client = Client::new(&args.target, args.udp, timeout)
        .map_err(|e| format!("{}: {e}", args.target))?;
    let peer = client.addr().to_string();
    let transport = if args.udp { "udp" } else { "tcp" };
    let mut all_ok = true;
    for i in 0..args.count.max(1) {
        if i > 0 {
            std::thread::sleep(interval);
            let next = (args.message.seq as u32 + i) % 10000;
            outgoing.message.seq = format!("{next:04}");
            if !args.message.no_timestamp {
                outgoing.stamp(args.message.time_offset);
            }
        }
        let frame = outgoing.frame();
        let mut ok = false;
        for attempt in 0..=args.retries {
            out.capture(log::Dir::Tx, transport, &peer, &frame);
            let label = if attempt > 0 {
                format!(" (retry {attempt})")
            } else {
                String::new()
            };
            let mut block = format!(
                "{} >> {transport} {peer} {} seq={}{}{label}\n",
                log::clock(),
                show(&outgoing.message.id),
                outgoing.message.seq,
                if outgoing.key.is_some() {
                    " (encrypted)"
                } else {
                    ""
                },
            );
            if out.verbose {
                block.push_str(&format!("     Raw       : {}\n", show_bytes(&frame)));
            }
            out.text(&block);
            match client.exchange(&frame) {
                Ok(reply) => {
                    let answered = reply.is_some();
                    ok = report_reply(&out, &outgoing, reply, &peer);
                    if answered {
                        break;
                    }
                }
                Err(e) => out.status(&format!("!! {transport} {peer}: {e}")),
            }
        }
        all_ok &= ok;
        if args.reconnect {
            client.disconnect();
        }
    }
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

/// Turn user-supplied text into frame bytes (between LF and CR).
fn input_to_frame(text: &str, force_hex: bool) -> Res<Vec<u8>> {
    let text = text.trim();
    if text.starts_with('{') {
        let cap = log::parse_capture_line(text).ok_or("not a capture line")?;
        return Ok(trim_delimiters(&cap.bytes).to_vec());
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let looks_hex = compact.len() >= 16
        && compact.len() % 2 == 0
        && compact.bytes().all(|b| b.is_ascii_hexdigit())
        && (compact.starts_with("0A") || compact.starts_with("0a"));
    if force_hex || looks_hex {
        let bytes = hex::decode(&compact).map_err(|e| format!("invalid hex: {e}"))?;
        return Ok(trim_delimiters(&bytes).to_vec());
    }
    let text = text.replace("<LF>", "").replace("<CR>", "");
    Ok(trim_delimiters(text.as_bytes()).to_vec())
}

fn decode_cmd(args: DecodeArgs) -> Res<ExitCode> {
    let keys = args.keys.ring()?;
    let inputs: Vec<String> = if args.frames.is_empty() {
        std::io::stdin()
            .lock()
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .collect()
    } else {
        args.frames.clone()
    };
    if inputs.is_empty() {
        return Err("nothing to decode: pass a frame as an argument or on stdin".into());
    }
    let now = args.check_time.then(now_unix);
    let mut clean = true;
    for input in &inputs {
        let result = input_to_frame(input, args.hex).and_then(|raw| {
            decode::decode(&raw, &keys, now, Window::default()).map_err(|e| e.to_string())
        });
        match result {
            Ok(d) => {
                clean &= !d.has_errors();
                if args.json {
                    println!("{}", d.to_json());
                } else {
                    println!("{}", d.headline());
                    print!("{}", d.render_text("  ", true));
                    println!();
                }
            }
            Err(e) => {
                clean = false;
                if args.json {
                    println!(
                        "{}",
                        sia_dc09::json::Object::new().str("error", &e).finish()
                    );
                } else {
                    println!("cannot decode: {e}\n");
                }
            }
        }
    }
    Ok(if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn proxy(args: ProxyArgs) -> Res<ExitCode> {
    let keys = args.keys.ring()?;
    let out = args.output.output()?;
    let addr = bind_addr(&args.bind, args.port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    let mut proxy = Proxy::new(args.upstream.clone(), keys, out);
    proxy.allow = parse_allow(&args.allow)?;
    proxy.out.status(&format!(
        "proxy listening on {addr}, relaying to {}",
        args.upstream
    ));
    Arc::new(proxy).run(listener);
    Ok(ExitCode::SUCCESS)
}

fn replay(args: ReplayArgs) -> Res<ExitCode> {
    let keys = args.keys.ring()?;
    let text = std::fs::read_to_string(&args.file)
        .map_err(|e| format!("cannot read {}: {e}", args.file.display()))?;
    let frames: Vec<Vec<u8>> = text
        .lines()
        .filter_map(log::parse_capture_line)
        .filter(|c| c.dir == "rx")
        .map(|c| c.bytes)
        .collect();
    if frames.is_empty() {
        return Err("no received (\"dir\":\"rx\") frames in the capture file".into());
    }
    let out = Output::stdout(Format::Text, false);
    let mut client = Client::new(&args.target, args.udp, secs(args.timeout, "--timeout")?)
        .map_err(|e| format!("{}: {e}", args.target))?;
    let interval = secs(args.interval, "--interval")?;
    let peer = client.addr().to_string();
    let mut all_ok = true;
    for (i, original) in frames.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(interval);
        }
        let raw = trim_delimiters(original);
        let decoded = decode::decode(raw, &keys, None, Window::default()).ok();
        // Default: byte-for-byte. With --retime: same message, current time.
        let mut sent = Outgoing {
            message: Message::default(),
            key: None,
            corrupt: Corrupt::None,
            keys: keys.clone(),
        };
        let mut wire = original.clone();
        if let Some(d) = &decoded {
            sent.message = Message {
                id: d.frame.id.clone(),
                seq: d.frame.seq.clone(),
                receiver: d.frame.receiver.clone(),
                prefix: d.frame.prefix.clone(),
                account: d.frame.account.clone(),
                data: d.data.clone().unwrap_or_default(),
            };
            sent.key = d.decryption.as_ref().map(|x| x.key.clone());
            if args.retime {
                if d.data.is_none() {
                    out.status(&format!(
                        "frame {}: cannot re-time (not decryptable); sending as captured",
                        i + 1
                    ));
                } else {
                    sent.stamp(0);
                    wire = sent.frame();
                }
            }
        }
        out.status(&format!(
            ">> frame {}/{}: {}",
            i + 1,
            frames.len(),
            decoded
                .as_ref()
                .map_or_else(|| show_bytes(raw), |d| d.headline())
        ));
        match client.exchange(&wire) {
            Ok(reply) => all_ok &= report_reply(&out, &sent, reply, &peer),
            Err(e) => {
                all_ok = false;
                out.status(&format!("!! {e}"));
            }
        }
    }
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    })
}

fn codes_cmd(args: CodesArgs) -> Res<ExitCode> {
    let query = args.query.unwrap_or_default().to_ascii_lowercase();
    let mut found = 0;
    for (table, name) in [(codes::SIA_CODES, "SIA"), (codes::CID_CODES, "CID")] {
        for (code, desc) in table {
            let hit = query.is_empty()
                || code.eq_ignore_ascii_case(&query)
                || (query.len() > 2 && desc.to_ascii_lowercase().contains(&query));
            if hit {
                println!("{name}  {code:<4} {desc}");
                found += 1;
            }
        }
    }
    if found == 0 {
        println!("no SIA or Contact ID code matches {query:?}");
        return Ok(ExitCode::from(2));
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    #[cfg(unix)]
    if matches!(
        cli.command,
        Some(Cmd::Encode(_) | Cmd::Decode(_) | Cmd::Codes(_))
    ) {
        daemon::default_sigpipe();
    }
    let result = match cli.command {
        None => listen(cli.listen),
        Some(Cmd::Listen(a)) => listen(a),
        Some(Cmd::Send(a)) => send(a),
        Some(Cmd::Encode(a)) => encode(a),
        Some(Cmd::Decode(a)) => decode_cmd(a),
        Some(Cmd::Proxy(a)) => proxy(a),
        Some(Cmd::Replay(a)) => replay(a),
        Some(Cmd::Codes(a)) => codes_cmd(a),
        #[cfg(feature = "console")]
        Some(Cmd::Console(a)) => console_cmd(a),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
