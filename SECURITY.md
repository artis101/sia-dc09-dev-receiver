# Security

## Reporting a vulnerability

Please report security problems privately through GitHub's "Report a vulnerability" button on the repository's Security tab rather than in a public issue. Include a way to reproduce the problem. You should get an answer within a week.

## What this tool is

A development and debugging aid for SIA DC-09. It has not been certified against any alarm-receiver standard (EN 50136, UL 1610, …) and offers no redundancy, persistence or delivery guarantees. If life or property depends on an alarm being delivered, use a certified receiver or monitoring service and treat this tool as a diagnostic alongside it.

## Limits of the protocol itself

No implementation can fix these:

- **Unencrypted DC-09 has no authentication.** Anyone who can reach the receiver can send events for any account, and anyone on the path can read, alter or drop them.
- **Encrypted DC-09 uses AES-CBC with a fixed all-zero IV and no message authentication code.** Content is confidential and forging a meaningful message without the key is impractical, but ciphertext is malleable, identical message prefixes produce identical ciphertext prefixes, and a receiver's accept/reject answers leak a little about tampered ciphertexts.
- **Replay protection is only the timestamp window** (40 s back, 20 s ahead by default). A captured message can be replayed within that window.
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
- only the standard encryption layout is accepted (the debugging fallbacks are off);
- replies follow the standard (`--reply AUTO`);
- refused messages are logged at a limited rate.

Also:

- Use `--allow` (or a firewall) to restrict who can connect.
- Keep keys in a file readable only by the service user (the tool warns otherwise), or in `SIA_DC09_KEY`. Keys on the command line are visible in the process list.
- Run as an unprivileged user. `contrib/sia-dc09-dev-receiver.service` is a systemd unit with a restrictive sandbox.
- Use a different random key per account, AES-256 if the panel supports it.
- Rotate the log and capture files; both contain alarm traffic. They are created with mode 0600.
- Keep the machine's clock synchronised, or valid messages will be refused.

## Protections built in

- No `unsafe` in the protocol library; the binary uses it only for daemon mode. All parsing is bounds-checked and covered by mutation fuzz tests, because the release build aborts on panic.
- Receive buffer capped at 64 KiB per connection; connection limits overall (64) and per address (8); idle timeout; a started frame must complete within 15 s; replies time out after 10 s; a connection is dropped after 64 consecutive invalid frames.
- Over UDP nothing is sent in answer to data that is not a well-formed frame, so the receiver cannot be used to reflect traffic at a spoofed address.
- Replies only echo header fields that are well-formed, so a peer cannot make the receiver emit arbitrary bytes.
- Everything received is escaped before it is printed, logged, or passed to an `--exec` hook; hooks are started without a shell, and at most four run at once.
- Keys are never printed; they are identified in logs by where they were configured.
- Tracking tables (accounts, recent frames) are bounded.
- Daemon mode only signals a previous instance after verifying it is this program, and refuses to follow symlinks for the PID, log and capture files.

## Not protected against

- A flood from an allowed address will still consume CPU and, outside `--strict`, log space.
- The proxy forwards whatever it receives; it is a debugging aid, not a filter.
- A local user who can read the key file, the environment of the process, or its memory.
