# Security

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" button on the repository's Security tab rather than in a public issue. Include a way to reproduce the problem. You should get an answer within a week.

## What this tool is

A development and debugging aid for SIA DC-09. It has not been certified against any alarm-receiver standard (EN 50136, UL 1610, …) and offers no redundancy, persistence or delivery guarantees. If life or property depends on an alarm being delivered, use a certified receiver or monitoring service and treat this tool as a diagnostic alongside it.

## Limits of the protocol itself

No implementation can fix these:

- **Unencrypted DC-09 has no authentication.** Anyone who can reach the receiver can send events for any account, and anyone on the path can read, alter or drop them.
- **Encrypted DC-09 uses AES-CBC with a fixed all-zero IV and no message authentication code.** Encryption gives confidentiality, not integrity. Someone who can capture and re-send traffic, but does not have the key, can flip chosen bits of a message at the cost of scrambling the 16 bytes before them. `--strict` rejects the cases where that damage would go unnoticed (see below), but only a network the attacker cannot reach — a VLAN, a VPN, `--allow` on a trusted segment — gives real integrity.
- **Identical message prefixes produce identical ciphertext prefixes**, so an observer can tell when the same kind of message repeats.
- **Replay protection is only the timestamp window** (40 s back, 20 s ahead by default). `--strict` remembers accepted messages for longer than the window and recognises a replay even when its sequence number or other clear-text header fields have been rewritten, so a replay is acknowledged (as a panel's retransmission must be) but not delivered twice. That memory is lost on restart.
- **The account number in the header is not encrypted.**
- **Nothing stops an attacker who controls the network from silently dropping messages.** Supervision heartbeats (`--supervision`) are the only way to notice.

So: keep panel and receiver on a network you trust (a dedicated VLAN or a VPN), and do not expose the port to the internet.

## Hardened operation

```sh
sia-dc09-dev-receiver --strict \
    --key-file /etc/sia-dc09/keys \
    --allow 192.168.1.50 \
    --bind 192.168.1.10 \
    --supervision 120
```

`--strict` means:

- only encrypted messages are acknowledged;
- only accounts with a key in the key file (`ACCOUNT=KEY` lines) are acknowledged, each with its own key — keys given with `--key` are ignored;
- the account inside the encrypted data must match the header account that selected the key;
- the timestamp must be present and inside the window;
- only the standard encryption layout is accepted (the debugging fallbacks are off), and the pad characters must be printable — a bit-flipped message shows up as a scrambled pad and is refused. Panels that pad with random bytes need `--allow-binary-pad`, which gives that check up: with it, a message whose pad happens to fill a whole block can have the 16 bytes after the pad rewritten by someone without the key;
- anything refused gets **no answer at all**. A standard receiver says `DUH` to what it cannot decrypt and `NAK` to a bad timestamp; that difference lets someone without the key test guesses about captured ciphertext. The price is that a misconfigured panel just sees timeouts — the reason is in the receiver's log;
- refused messages are logged briefly and at a limited rate (two per second), and are not written to the capture file beyond that rate;
- the key file must not be accessible to other users.

Also:

- Use `--allow` (or a firewall) to restrict who can connect.
- Keep keys in a file readable only by the service user (the tool warns otherwise), or in `SIA_DC09_KEY`. Keys on the command line are visible in the process list.
- Run as an unprivileged user. `contrib/sia-dc09-dev-receiver.service` is a systemd unit with a restrictive sandbox.
- Use a different random key per account, AES-256 if the panel supports it.
- Rotate the log and capture files; both contain alarm traffic. They are created with mode 0600.
- Keep the machine's clock synchronised, or valid messages will be refused.

## Protections built in

- No `unsafe` in the protocol library; the binary uses it only for daemon mode. All parsing is bounds-checked and covered by mutation fuzz tests, because the release build aborts on panic.
- Frames are capped at 8 KiB (the protocol cannot describe more than 4 KiB), findings per frame at 16, and every printed field is length-limited, so one message cannot produce a large log entry.
- Connection limits overall (64) and per address (8; IPv6 counted per /64); idle timeout that line noise does not reset; a started frame must complete within 15 s; replies time out after 10 s; a connection is dropped after 64 consecutive invalid frames.
- Over UDP nothing is sent in answer to data that is not a well-formed frame, and at most one reply is sent per datagram, so the receiver cannot be used to reflect or multiply traffic at a spoofed address.
- Replies only echo header fields that are well-formed, so a peer cannot make the receiver emit arbitrary bytes.
- Everything received is escaped before it is printed, logged, or passed to an `--exec` hook. Hooks are started without a shell and run one at a time from a queue (256 events), so a burst delays delivery instead of dropping it; a hook running longer than 30 s is killed. If the queue ever overflows, the log says so loudly.
- Keys are never printed; they are identified in logs by where they were configured.
- Tracking tables (accounts, recent frames) are bounded.
- Daemon mode only signals a previous instance after verifying it is this program, and refuses to follow symlinks for the PID, log and capture files.

## Not protected against

- A flood from an allowed address will still consume CPU and, outside `--strict`, log space. Rotate logs with a size limit.
- An event is acknowledged to the panel before the `--exec` hook has run. If the hook fails or the process stops in between, the panel believes the event was delivered.
- GitHub Actions used for builds are referenced by version tag, not commit hash.
- The proxy forwards whatever it receives; it is a debugging aid, not a filter.
- A local user who can read the key file, the environment of the process, or its memory.
