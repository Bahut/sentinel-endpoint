## What and why

## Checks run (state live host check vs fixture check)
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] Frontend: typecheck, lint, tests (if `desktop/` changed)

## Safety review
- [ ] No credentials, logs, baselines, quarantine data or personal paths in the diff
- [ ] No new network calls; no collection of camera/microphone/screen content
- [ ] Anything that changes the host needs explicit confirmation and has a test
- [ ] Heuristics are labelled with their limits; no claim of proof of malware
- [ ] CHANGELOG and docs updated; unverified behaviour recorded in Known limitations
