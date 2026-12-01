# Changelog

## 0.2.0 — unreleased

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
