# Contributing

Thanks for your interest. SENTINEL is a small, security-sensitive project; changes are reviewed with that in mind.

## Ground rules

- Keep data local. No network calls for analysis, no uploads, no collection of camera/microphone/screen **content**.
- Read-only by default. Anything that changes the host needs an explicit confirmation path and a test.
- Heuristics must be labelled as heuristics and state their limits. Do not describe findings as proof of malware.
- Do not add dependencies without a clear reason; commit `Cargo.lock` and `desktop/package-lock.json` changes.
- Never commit real logs, baselines, quarantine files, `.env` files, credentials or personal paths. Use temporary `HOME`/state directories and fixtures in tests; tests must not touch real user configuration.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cd desktop && npm ci --ignore-scripts && npm run typecheck && npm run lint && npm test
```

The desktop Rust crate (`desktop/src-tauri`) needs GTK 3 and WebKitGTK 4.1 development headers and is built separately (`cargo clippy --locked -- -D warnings`). Host ClamAV tests are `#[ignore]`d: `cargo test --locked -- --ignored --test-threads=1`.

## Pull requests

- One module or concern per commit, with a message that says why.
- State which checks you ran and whether each was a live host check or a fixture check.
- Update `CHANGELOG.md` and relevant docs. If behaviour is unverified, say so in [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md).

By contributing you agree your contribution is licensed under the MIT license of this project.
