# Changelog

## Unreleased

### Added

- `console`: an interactive terminal UI. You play the alarm panel, and see what the monitoring station decodes, how it answers, and what an eavesdropper reads. It includes a built-in station with switchable reply modes, fault injection, and SIA and Contact ID formats. It is the default `console` cargo feature and pulls in `ratatui` and `crossterm`; build with `--no-default-features` to leave it out.
- `console --listen [ADDR:]PORT`: station mode. A real panel reports to the console, which shows what the monitoring station sees. Reply mode and reply faults can be changed while the panel stays connected.
- Contact ID:
  - Compact (`QEEEGGZZZ`) and `18`-prefixed layouts are decoded and flagged with `cid-layout`; non-canonical spacing with `cid-spacing`; hex letters with `cid-hex-digit`.
  - Events are described with their qualifier: E/R/P, restored, and OPENING/CLOSING for open/close.
  - The third field is labelled as a zone or a user number by event code.
  - JSON output adds `summary`, `address` and `layout`.
- Library: `server::Config::observer` reports every handled frame with the reply sent. `Receiver::set_reply_mode` and `set_faults` change behaviour at run time.

## 0.2.1 — 2026-12-01

Fixes from an independent security review of 0.2.0. Nothing here affects 0.1.x, which had none of these features.

### Security

- `--strict`: a captured message could be replayed by rewriting its clear-text sequence number; replays are now recognised by content, not by raw bytes.
- `--strict`: a message whose pad filled a whole block could be altered without the key (CBC bit-flipping). The pad must now be printable; `--allow-binary-pad` opts out for panels that need it.
- `--strict`: refused messages are no longer answered. The `DUH`/`NAK` difference allowed probing of captured ciphertext.
- `--exec`: hooks are queued and run in order instead of being skipped when four were busy, which let a burst suppress delivery of a real event. Overrunning hooks are killed.
- Terminal escape sequences could reach the text log through the account-mismatch diagnostic, and C1 control characters through JSON output.
- A peer sending line noise could hold a connection open past the idle timeout.
- One UDP datagram containing many frames produced many replies.
- Log growth: frames are capped at 8 KiB, findings per frame at 16, printed fields are length-limited; in strict mode refused messages are logged in brief and the capture file follows the same rate limit.
- Proxy: per-address connection limit and logging of refused connections.
- Existing log and capture files with wider permissions are tightened to 0600 on open; `--strict` refuses a key file other users can read.
- `--supervision` now watches configured accounts from start-up, so one that never reports is flagged.

## 0.2.0 — 2026-12-01

The receiver grew into a toolkit. Existing command lines keep working, with the behaviour changes listed below.

### Added

- Subcommands: `send` (panel simulator), `encode`, `decode`, `proxy`, `replay`, `codes`. Running without a subcommand still starts the receiver.
- UDP transport alongside TCP (`--transport`).
- Decoding of SIA DC-03 events (codes, modifiers, text), Ademco Contact ID, extended data blocks, and timestamps, with built-in code tables.
- Diagnostics with stable codes for every deviation from the standard.
- `--reply AUTO` (standard receiver behaviour) and `--reply NONE`.
- Timestamp window check with a hint for timezone mistakes.
- Keys: several `--key` candidates, `ascii:` keys, per-account keys, `--key-file`, `SIA_DC09_KEY`; automatic hex-vs-ASCII discovery; wrong-IV detection.
- JSON output (`--format json`), raw capture files (`--capture`), supervision watchdog (`--supervision`), event hook (`--exec`).
- Fault injection: `--reply-delay`, `--drop-every`, `--corrupt-reply`.
- Hardening: `--strict`, `--require-encryption`, `--known-accounts-only`, `--allow`, per-address connection limit, partial-frame timeout, write timeout, bounded tracking tables.
- Library crate `sia_dc09`.

### Changed

- **Encryption now follows the standard**: all-zero IV, leading pad characters, everything after `[` encrypted. The PKCS#7 layout that 0.1.x expected is still decrypted as a fallback and flagged as non-standard.
- **Replies now follow the standard**: `"ACK"0001R1L0#1234[]` (account and empty data block included); replies to encrypted messages are encrypted and timestamped; `NAK` is `"NAK"0000R0L0A0[]_timestamp`.
- The header is parsed as the standard defines it (`Rrcvr`, `Lpref`, `#acct`). 0.1.x read the digits after `L` as a length.
- There is no default AES key any more. Pass `--key` (0.1.x defaulted to `DEADBEEFCAFEBABEDEADBEEFCAFEBABE`).
- `--daemon`: the log file is created with mode 0600; a running instance is only restarted if the PID file really points at this program.

### Fixed

- Crash (remote denial of service) on frames containing multi-byte UTF-8 in the first 8 bytes.
- `--daemon` could send SIGTERM to an unrelated process named by a stale PID file.
- Invalid `--key` hex caused a panic instead of an error message.
- A peer sending one byte at a time could hold a connection slot indefinitely.
- Terminal escape sequences in received data were printed verbatim.
- Stale reference to a non-existent `build-musl.sh` in `.cargo/config.toml`.

## 0.1.1

- Hardened networking, configurable AES IV, CI.

## 0.1.0

- Initial release.
