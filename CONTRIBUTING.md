# Contributing

Bug reports with a captured frame are the most useful contribution: run with `--capture file.jsonl`, or paste the output of `-v`. Remove or change account numbers first, and never post a real key.

For code changes:

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

- Anything that parses bytes from the network must not be able to panic — the release build aborts on panic. Add a test with the input that used to break.
- Deviations seen on real panels are welcome: tolerate them on input, report them with a diagnostic code, and never emit them.
- Keep the dependency list short; the binary is meant to fit on router-class hardware.
- Security issues go through the process in [SECURITY.md](SECURITY.md), not public issues.
