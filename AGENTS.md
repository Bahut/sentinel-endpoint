# SENTINEL development

- Read `PLAN.md` and `PROGRESS.md` first. Work on one module at a time; update progress and commit each completed module. Avoid re-reading unchanged files and spawning subagents.
- Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo test --workspace --locked`. Add a live or fixture check for each collector, and record which kind of check ran.
- Keep data local and label permission, sampling and attribution gaps. Never treat a heuristic as authorization to change the host. Never collect sensor content or perform offensive network operations.
- Ask before privileged installation, enabling services, or changing host security settings. Leave unfinished modules out of completed commits. Keep the lockfile checked in.
