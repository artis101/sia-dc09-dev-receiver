# SIA DC-09 Dev Receiver

A debugging and development toolkit for the SIA DC-09 alarm reporting protocol — the protocol alarm panels (Ajax, Hikvision AX Pro, DSC, Honeywell, Paradox, Jablotron, …) use to report events to a monitoring station over IP.

One small binary that can:

- **receive** — listen on TCP and UDP, explain every message in plain language, and answer `ACK`/`NAK`/`DUH` the way you choose
- **send** — act as a panel: send events and heartbeats to any receiver and check its reply
- **decode** — explain a frame you paste from a log or a packet capture
- **console** — an interactive terminal UI: you play the panel, and see what the monitoring station decodes, how it answers, and what anyone on the wire can read
- **proxy** — sit between your panel and its real receiver and show both sides of the conversation
- **replay** — re-send captured traffic
- **look up** SIA and Contact ID event codes

It is a development aid. It is **not** a certified alarm receiver; see [Security](#security) before letting anything depend on it.

## Install

```sh
cargo install --path .
```

or grab a binary from the releases page. For small ARMv7 Linux devices see [Device build](#device-build).

## Quick start

Start the receiver (port 1111, TCP and UDP):

```sh
sia-dc09-dev-receiver --bind 127.0.0.1
```

In another terminal, send it a burglary alarm for zone 1001:

```sh
sia-dc09-dev-receiver send 127.0.0.1:1111 --account 1234 --event "Nri1/BA1001"
```

The receiver prints:

```
[14:50:40Z] >> tcp 127.0.0.1:35976 SIA-DCS seq=0001 acct=1234 — BA 1001 Burglary Alarm
     Account   : 1234
     Kind      : N (new event)
     Modifier  : ri = 1 (area/partition)
     Event     : BA — Burglary Alarm (zone/user 1001)
     Timestamp : 14:50:40,12-01-2026 = 2026-12-01T14:50:40Z (skew +0 s)
[14:50:40Z] << ACK
```

Point your alarm panel at the machine's address and port 1111 to see what it really sends.

## Receiving

```sh
sia-dc09-dev-receiver [listen] [OPTIONS]
```

Running without a subcommand is the same as `listen`, and all 0.1.x flags still work.

| Option | Meaning |
| --- | --- |
| `-p, --port` / `--bind` | Where to listen (default `0.0.0.0:1111`) |
| `--transport tcp\|udp\|both` | Default `both` |
| `-r, --reply ACK\|NAK\|DUH\|AUTO\|NONE` | Fixed answer (default `ACK`), standard behaviour (`AUTO`), or silence |
| `-k, --key`, `--key-file`, `--account-key ACCT=KEY` | AES keys, see [Encryption](#encryption) |
| `--format json` | One JSON object per message instead of text |
| `-v, --verbose` | Show every header field and the raw frame |
| `--capture FILE` | Append every raw frame (both directions) to a JSON-lines file |
| `--supervision SECS` | Warn when an account that was reporting goes silent |
| `--exec PROGRAM` | Run a program for every accepted message |
| `--allow IP[/LEN]` | Only talk to these peers |
| `--strict` | Hardened mode, see [Security](#security) |
| `-d, --daemon`, `--pid-file`, `-l, --log-file` | Run in the background (Unix) |

### Reply modes

- `ACK`, `NAK`, `DUH` — always give that answer, whatever arrives. Useful for testing how a panel reacts. Frames with a bad CRC or length get `DUH`.
- `AUTO` — behave like a standard receiver: `ACK` valid messages, `NAK` messages whose timestamp is outside the window (−40 s / +20 s, adjustable with `--window-past` / `--window-future`), `DUH` messages that cannot be processed (unknown type, cannot decrypt), and stay silent on CRC or length errors.
- `NONE` — never answer, to watch the panel's retry behaviour.

Replies to encrypted messages are encrypted with the same key and carry a timestamp, as the standard requires.

### Diagnostics

Every deviation from the standard is reported with a stable code, for example:

- `crc-mismatch`, `length-mismatch`, `length-decimal` (length written in decimal instead of hex), `crc-lowercase`
- `timestamp-skew` — including a hint when the offset is a whole number of hours (panel sending local time instead of UTC)
- `decrypt-failed`, `iv-mismatch` (right key, non-standard IV), `encryption-nonstandard`
- `prefix-missing`, `account-format`, `account-mismatch`, `sia-code-unknown`, `cid-format`
- duplicate frames (a panel retransmitting because it did not like the reply)

### Fault injection

Test how a sender copes with a bad receiver:

```sh
sia-dc09-dev-receiver --reply-delay 3000        # answer late
sia-dc09-dev-receiver --drop-every 3            # withhold every third reply
sia-dc09-dev-receiver --corrupt-reply crc       # answer with a broken CRC
```

### Running a program on events

```sh
sia-dc09-dev-receiver --reply auto --exec ./contrib/notify-hook.sh
```

The program is started directly (no shell) for each accepted, non-duplicate message, one at a time in arrival order (a hook that runs longer than 30 s is killed), with `SIA_ID`, `SIA_ACCOUNT`, `SIA_SEQ`, `SIA_CODE`, `SIA_ZONE`, `SIA_SUMMARY`, `SIA_ENCRYPTED` and `SIA_PEER` in its environment and the full JSON description on stdin.

## Encryption

DC-09 encrypts with AES-128/192/256 in CBC mode. Give the key the same way your panel takes it:

```sh
--key DEADBEEFCAFEBABEDEADBEEFCAFEBABE     # 32/48/64 hex digits
--key ascii:0123456789abcdef               # 16/24/32 characters used as-is
--account-key 1234=ascii:0123456789abcdef  # key for one account
--key-file keys.txt                        # one KEY or ACCOUNT=KEY per line
```

`SIA_DC09_KEY` in the environment works too. Prefer the key file or the environment variable over `--key`: command lines are visible to other users on the machine.

Hex or characters is the most common source of "wrong key" trouble, so a 32-character string of hex digits is tried both ways and the log says which reading worked. Several `--key` options may be given; each is tried.

The standard layout (all-zero IV, pad characters in front of the data, no block padding) is tried first. Non-standard layouts — PKCS#7 padding, a custom IV given with `--iv` — are tried afterwards and flagged, and a message that decrypts everywhere except its first block is reported as an IV problem rather than a wrong key.

## Sending

```sh
sia-dc09-dev-receiver send [HOST:PORT] [OPTIONS]
```

```sh
# SIA event, encrypted
sia-dc09-dev-receiver send 192.168.1.10:1111 -a 1234 -e "Nri1/BA1001" --key ascii:0123456789abcdef

# Contact ID event over UDP
sia-dc09-dev-receiver send 192.168.1.10:1111 --udp -t cid -e "1130 01 005"

# Supervision heartbeat every 30 s, ten times
sia-dc09-dev-receiver send 192.168.1.10:1111 -t null -n 10 --interval 30

# Does the receiver reject a clock that is an hour off? A broken CRC?
sia-dc09-dev-receiver send 192.168.1.10:1111 --time-offset -3600
sia-dc09-dev-receiver send 192.168.1.10:1111 --corrupt crc --timeout 2
```

The reply is checked like a careful panel would: CRC, length, matching sequence number and account, encryption, timestamp. The exit status is `0` if every message got a clean `ACK`, `2` otherwise.

`encode` takes the same message options and prints the frame instead of sending it.

## Decoding

```sh
sia-dc09-dev-receiver decode '5715002F"ADM-CID"0247R4F39L4F39#4F39[#4F39|3401 01 057]'
```

Frames can be given as text (with or without the LF/CR delimiters), as hex starting at the LF (`0A…0D`, e.g. copied from Wireshark), or as lines of a `--capture` file; with no arguments they are read from stdin. Add `--key` for encrypted frames and `--json` for machine-readable output. The exit status is `2` if any frame has errors.

## Console

```sh
sia-dc09-dev-receiver console --key ascii:0123456789abcdef
```

A full-screen terminal UI where you are the alarm panel. Without a target it starts its own monitoring station on loopback; give `HOST:PORT` to report to a real receiver instead.

- **Panel keypad** — burglary, fire, panic, medical, duress, tamper, arm/disarm, AC loss/restore, low battery, restores, test report and heartbeat, in SIA or Contact ID format (`m`). Hotkeys `1`–`0` and `n` send at once; `c` sends any event data you type.
- **Alarm queue** — every message as the station operator would see it: category (alarm, trouble, restore, open/close, test, supervision), account, event, zone, area, and whether it was delivered (`ACK`, refused, timed out).
- **Inspect** (`v`) — *Operator*: the station's full decode and findings, what the standard says it should answer and what it did answer. *Wire*: both frames, colour-coded field by field, with a hex dump. *Eavesdropper*: what someone without the key reads off the wire. *Station log*: the built-in station's own log.
- **Things to break** — `e` turns encryption on or off, `t` switches TCP/UDP, `f` cycles faults (bad CRC, bad length, clock an hour off, clock ahead, no timestamp), `r` changes how the built-in station answers (`AUTO`, `ACK`, `NAK`, `DUH`, `SILENT`, `FLAKY`), and `h` sends automatic heartbeats.

### Station mode: see what the security company sees

```sh
sia-dc09-dev-receiver console --listen 1111 --key-file keys.txt
```

Point a real panel or alarm platform at this machine's address, port 1111 (TCP or UDP). The console becomes the monitoring station:
- **Alarm queue:** every incoming message as an operator would see it, with the answer sent back.
- **Reporting panels:** one entry per account, with its source address, latest event and last heartbeat.
- **Inspect:** the Operator, Wire and Eavesdropper views for the panel's own frames.
- **Things to break:** `r` changes the station's answer (AUTO, ACK, NAK, DUH, SILENT, FLAKY) and `f` injects reply faults (late reply, bad CRC, bad length), both taking effect on open connections. Use them to watch how the panel retries.

ADM-CID is shown the way station software presents Contact ID:
- **Qualifiers:** `E130 Burglary alarm`; `R130 … — restored`; `R401 … — CLOSING (armed)` and `E401 … — OPENING (disarmed)` for open/close; `P602 … — still present` for qualifier 6.
- **Zone or user:** the third field is labelled as a zone or a user number depending on the event code.
- **Layouts:** compact (`113001005`) and `18`-prefixed (`18 1130 01 005`) data is decoded too, and flagged, because many receivers only accept the spaced DC-09 form.

The station accepts messages from anyone who can reach the port; use it on a network you trust.

Options: `-l/--listen`, `--udp`, `-a/--account`, `--prefix`, `--receiver`, `-r/--reply` (built-in station), `--heartbeat SECS`, `--cid`, `--timeout`, and the usual key options.

The console is a default cargo feature. Build without it (`--no-default-features`) for the smallest binary.

## Proxy

To see what your panel and its real monitoring station say to each other, point the panel at this machine and name the real receiver:

```sh
sia-dc09-dev-receiver proxy receiver.example.com:5000 --port 1111 --key-file keys.txt
```

Bytes are forwarded unmodified in both directions (TCP); each complete frame is explained as it passes. Without the key, encrypted messages are still shown with their header fields.

## Capture and replay

```sh
sia-dc09-dev-receiver --capture traffic.jsonl
sia-dc09-dev-receiver replay traffic.jsonl 127.0.0.1:1111            # byte for byte
sia-dc09-dev-receiver replay traffic.jsonl 127.0.0.1:1111 --retime   # with current timestamps
```

Capture files contain your alarm traffic; they are created readable by you only.

## Event codes

```sh
sia-dc09-dev-receiver codes BA        # SIA code
sia-dc09-dev-receiver codes 130       # Contact ID code
sia-dc09-dev-receiver codes tamper    # search descriptions
```

## Security

DC-09 is an old protocol. Unencrypted messages can be forged by anyone who can reach the port. Encrypted messages use AES-CBC without a message authentication code, which keeps content private and makes blind forgery hard, but is weaker than modern authenticated encryption. Treat the network between panel and receiver as part of the security boundary.

By default this tool is a test bench: it accepts anything from anyone and says `ACK`. If something real depends on it, run it hardened:

```sh
sia-dc09-dev-receiver --strict --key-file keys.txt --allow 192.168.1.50 --bind 192.168.1.10
```

`--strict` acknowledges only encrypted messages from accounts listed in the key file (`ACCOUNT=KEY` lines), with a timestamp inside the window, in the standard encryption layout. Everything else gets no answer at all, and logging of refused messages is rate limited. If your panel pads encrypted messages with random bytes it will be refused until you add `--allow-binary-pad`; read the trade-off in SECURITY.md first.

[SECURITY.md](SECURITY.md) has the threat model, the built-in protections, the limits of what this tool can promise, and how to report a vulnerability. `contrib/sia-dc09-dev-receiver.service` is a locked-down systemd unit.

## Library

The protocol code is also a Rust library (`sia_dc09`): frame parsing and building, encryption, payload decoding. See `src/lib.rs`.

## Device build

`scripts/build-armv7-musl.sh` builds an `armv7-unknown-linux-musleabihf` release binary in Docker, for router-class hardware and other small ARMv7 Linux targets.

```sh
./scripts/build-armv7-musl.sh
```

Tagged releases build binaries for common Linux, macOS and Windows targets through GitHub Actions:

```sh
git tag v0.2.1
git push origin v0.2.1
```

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).

## License

BSD 2-Clause. You can use, copy, modify, and distribute it freely, including in commercial projects, as long as the license notice is preserved.

The SIA event code descriptions are derived from the table published with [pysiaalarm](https://github.com/eavanvalkenburg/pysiaalarm) (MIT).
