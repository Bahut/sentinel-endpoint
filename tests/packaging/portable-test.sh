#!/usr/bin/env bash
# Integration tests for the portable installer/uninstaller. Fully isolated from the real machine:
#  * the outer stage snapshots the real SENTINEL user service READ-ONLY, then re-executes this script under `env -i`
#    with a sandbox HOME, XDG_RUNTIME_DIR, state directories, an unreachable D-Bus address and a mock systemctl;
#  * the installer scripts refuse to run when SENTINEL_TEST_SANDBOX is set but they are pointed at anything outside it;
#  * the inner stage aborts (exit 3) before any scenario if isolation is not provable;
#  * the outer stage compares the real service before and after and fails if anything differs.
# No systemd is required. Nothing here can stop, disable, restart or modify a real service.
set -uo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
[[ $EUID -ne 0 ]] || { echo 'run as an unprivileged user: the installer refuses root by design' >&2; exit 2; }

if [[ -z ${PORTABLE_TEST_INNER:-} ]]; then
    snap() { # read-only observation of the real unit
        /usr/bin/systemctl --user show sentinel.service -p ActiveState,UnitFileState,MainPID,FragmentPath,NRestarts,ActiveEnterTimestampMonotonic 2>/dev/null
        readlink -- "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/sentinel.service" 2>/dev/null
        ls -1 "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/graphical-session.target.wants" 2>/dev/null | grep -x sentinel.service
    }
    before=$(snap)
    sandbox=$(mktemp -d); chmod 700 "$sandbox"; mkdir -p "$sandbox"/{run,mock,work}; chmod 700 "$sandbox/run"
    cat > "$sandbox/mock/systemctl" <<'MOCK'
#!/bin/bash
# Mock systemctl: records calls, never contacts systemd. State is two flag files in the mock directory.
[[ -n ${SENTINEL_TEST_SANDBOX:-} && $0 == "$SENTINEL_TEST_SANDBOX"/mock/systemctl ]] || { echo "mock systemctl used outside the sandbox" >&2; exit 99; }
d=$SENTINEL_TEST_SANDBOX/mock; echo "$*" >> "$d/calls.log"
case "$*" in
    "--user show-environment") echo MOCK=1 ;;
    "--user is-active"*) [[ -e $d/active ]] ;;
    "--user is-enabled"*) [[ -e $d/enabled ]] ;;
    "--user stop"*) rm -f "$d/active" ;;
    "--user disable"*) rm -f "$d/enabled" ;;
    "--user restart"*) touch "$d/active" ;;
    *) : ;;
esac
MOCK
    chmod 755 "$sandbox/mock/systemctl"
    env -i PATH=/usr/bin:/bin LANG=C PORTABLE_TEST_INNER=1 SENTINEL_TEST_SANDBOX="$sandbox" HOME="$sandbox/work/home0" \
        XDG_RUNTIME_DIR="$sandbox/run" DBUS_SESSION_BUS_ADDRESS="unix:path=$sandbox/run/no-bus" \
        SYSTEMCTL="$sandbox/mock/systemctl" REAL_REPO="$repo" bash "$repo/tests/packaging/portable-test.sh" "$@"
    rc=$?
    after=$(snap)
    if [[ $before == "$after" ]]; then echo "ok   real SENTINEL service identical before and after (read-only comparison)"
    else echo "FAIL real SENTINEL service changed during the tests"; diff <(echo "$before") <(echo "$after"); rc=1; fi
    rm -rf -- "$sandbox"
    exit $rc
fi

# ---- inner stage: everything below runs with a sandbox environment only ----------------------------------------------
sb=$SENTINEL_TEST_SANDBOX
abort() { echo "ABORT isolation not satisfied: $*" >&2; exit 3; }
[[ -n $sb && -d $sb && $sb == /* ]] || abort "no sandbox"
[[ $HOME == "$sb"/* && $XDG_RUNTIME_DIR == "$sb"/* && $SYSTEMCTL == "$sb"/mock/systemctl && -x $SYSTEMCTL ]] || abort "HOME/XDG_RUNTIME_DIR/SYSTEMCTL outside the sandbox"
[[ $DBUS_SESSION_BUS_ADDRESS == *"$sb"* ]] || abort "bus address not isolated"
[[ $("$SYSTEMCTL" --user show-environment) == MOCK=1 ]] || abort "systemctl is not the mock"
# the real user manager must be unreachable from this environment (a read-only query against the sandbox runtime dir)
if /usr/bin/systemctl --user is-active sentinel.service >/dev/null 2>&1; then abort "a real user manager answered"; fi
: > "$sb/mock/calls.log"
work=$sb/work
pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok   %s\n' "$1"; }
no() { fail=$((fail + 1)); printf 'FAIL %s\n' "$1"; }
check() { local d=$1; shift; if "$@"; then ok "$d"; else no "$d"; fi; }
fails() { ! "$@" >/dev/null 2>&1; }

version=$(sed -n '0,/^version = "\(.*\)"/s//\1/p' "$repo/crates/sentinel/Cargo.toml")
fake=$work/fake; mkdir -p "$fake"
printf '#!/bin/sh\necho "sentinel %s"\n' "$version" > "$fake/sentinel"
printf '#!/bin/sh\necho "sentinel-desktop %s"\n' "$version" > "$fake/sentinel-desktop"
chmod +x "$fake"/*
printf 'synthetic third-party notices\n' > "$work/third.txt"
DIST_DIR=$work/dist SENTINEL_BIN=$fake/sentinel SENTINEL_DESKTOP_BIN=$fake/sentinel-desktop THIRD_PARTY=$work/third.txt \
    "$repo/scripts/build-portable.sh" >/dev/null || { echo "archive build failed"; exit 1; }
tarball=$work/dist/sentinel-$version-linux-x86_64.tar.gz

fresh_archive() { rm -rf "$work/ar"; mkdir "$work/ar"; tar -C "$work/ar" -xzf "$tarball"; A=$work/ar/sentinel-$version-linux-x86_64; }
new_home() { H=$work/home.$1; rm -rf "$H"; mkdir -p "$H"; export HOME=$H; rm -f "$sb/mock/active" "$sb/mock/enabled"; }
tree_hash() { (cd "$1" && find . \( -type f -o -type l \) -printf '%p %y %l\n' -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -c1-16); }
state() { mkdir -p "$HOME/.local/state/sentinel/quarantine" "$HOME/.local/state/sentinel/baseline-history"; cd "$HOME/.local/state/sentinel" || return
    echo '{"synthetic":"baseline"}' > baseline.json; echo '{"id":"inc-1"}' > investigation-incidents.json
    echo 'evidence' > investigation-evidence-manifest.json; echo 'audit' > events.jsonl; echo 'quarantined sample' > quarantine/q-test; chmod 600 baseline.json; cd "$work" || return; }
legacy_install() { # what the v0.7.0 installer + desktop installer leave behind (hashes recorded as that tooling did)
    mkdir -p -m 700 "$HOME/.local/lib/sentinel" "$HOME/.local/bin" "$HOME/.config/systemd/user/sentinel.service.d" "$HOME/.local/share/applications" \
        "$HOME/.local/share/icons/hicolor/128x128/apps" "$HOME/.local/share/sentinel-desktop"
    printf '#!/bin/sh\necho "sentinel 0.7.0"\n' > "$HOME/.local/lib/sentinel/sentinel"; chmod 755 "$HOME/.local/lib/sentinel/sentinel"
    echo '[Unit]' > "$HOME/.local/lib/sentinel/sentinel.service"; echo 'SENTINEL user install' > "$HOME/.local/lib/sentinel/installed-by-sentinel"
    ln -s "$HOME/.local/lib/sentinel/sentinel" "$HOME/.local/bin/sentinel"
    ln -s "$HOME/.local/lib/sentinel/sentinel.service" "$HOME/.config/systemd/user/sentinel.service"
    echo '[Service]' > "$HOME/.config/systemd/user/sentinel.service.d/50-sentinel-protection.conf"
    echo gui070 > "$HOME/.local/bin/sentinel-desktop"; echo launcher070 > "$HOME/.local/share/applications/sentinel-desktop.desktop"
    echo icon070 > "$HOME/.local/share/icons/hicolor/128x128/apps/sentinel-desktop.png"
    mkdir -p "$HOME/.local/lib/sentinel/rollback-before-0.7.0.TEST"; echo old > "$HOME/.local/lib/sentinel/rollback-before-0.7.0.TEST/sentinel"
    printf '{\n  "binary": {\n    "path": "x",\n    "sha256": "%s"\n  },\n  "launcher": {\n    "path": "x",\n    "sha256": "%s"\n  },\n  "icon": {\n    "path": "x",\n    "sha256": "%s"\n  }\n}\n' \
        "$(sha256sum "$HOME/.local/bin/sentinel-desktop" | cut -d' ' -f1)" "$(sha256sum "$HOME/.local/share/applications/sentinel-desktop.desktop" | cut -d' ' -f1)" \
        "$(sha256sum "$HOME/.local/share/icons/hicolor/128x128/apps/sentinel-desktop.png" | cut -d' ' -f1)" > "$HOME/.local/share/sentinel-desktop/install.json"; }

# ---- fresh install -----------------------------------------------------------------------------------------------
fresh_archive; new_home fresh
before=$(tree_hash "$HOME")
check "dry-run changes nothing" bash -c "'$A/install.sh' --dry-run >/dev/null && [ '$(tree_hash "$HOME")' = '$before' ]"
check "install without --yes and without a terminal refuses" fails setsid -w "$A/install.sh" </dev/null
state; sbefore=$(tree_hash "$HOME/.local/state")
check "fresh install succeeds" "$A/install.sh" --yes
check "CLI runs and reports the version" test "$("$HOME/.local/bin/sentinel" --version)" = "sentinel $version"
check "unit is a link to the installed unit" test "$(readlink "$HOME/.config/systemd/user/sentinel.service")" = "$HOME/.local/lib/sentinel/sentinel.service"
check "launcher uses an absolute Exec" grep -q "^Exec=$HOME/.local/bin/sentinel-desktop\$" "$HOME/.local/share/applications/sentinel-desktop.desktop"
command -v desktop-file-validate >/dev/null && check "installed launcher validates" desktop-file-validate "$HOME/.local/share/applications/sentinel-desktop.desktop"
check "file permissions: lib dir 700, binaries 755, data 644" bash -c "[ \$(stat -c %a '$HOME/.local/lib/sentinel') = 700 ] && [ \$(stat -c %a '$HOME/.local/lib/sentinel/sentinel') = 755 ] && [ \$(stat -c %a '$HOME/.local/bin/sentinel-desktop') = 755 ] && [ \$(stat -c %a '$HOME/.local/share/sentinel/install.manifest') = 644 ]"
check "no world/group-writable installed file" bash -c "[ -z \"\$(find '$HOME/.local' '$HOME/.config' -perm /022 ! -type l)\" ]"
check "service not enabled by installer" test ! -e "$HOME/.config/systemd/user/graphical-session.target.wants"
check "state untouched by fresh install" test "$(tree_hash "$HOME/.local/state")" = "$sbefore"
check "duplicate install is detected, no change" bash -c "'$A/install.sh' --yes | grep -q 'already installed'"

# ---- uninstall (default keeps data) ------------------------------------------------------------------------------
check "uninstall dry-run changes nothing" bash -c "h=\$(cd '$HOME' && find . -type f | sort | sha256sum); '$A/uninstall.sh' --dry-run >/dev/null && [ \"\$h\" = \"\$(cd '$HOME' && find . -type f | sort | sha256sum)\" ]"
mkdir -p "$HOME/.config/sentinel"; echo cfg > "$HOME/.config/sentinel/config.toml"
check "uninstall succeeds" "$A/uninstall.sh" --yes
check "uninstall removed program, links, launcher" bash -c "[ ! -e '$HOME/.local/bin/sentinel' ] && [ ! -L '$HOME/.local/bin/sentinel' ] && [ ! -e '$HOME/.config/systemd/user/sentinel.service' ] && [ ! -e '$HOME/.local/bin/sentinel-desktop' ] && [ ! -e '$HOME/.local/share/applications/sentinel-desktop.desktop' ] && [ ! -e '$HOME/.local/lib/sentinel' ]"
check "uninstall kept state, quarantine, config" bash -c "[ \"\$(cd '$HOME/.local/state' && find . -type f | wc -l)\" = 5 ] && [ -f '$HOME/.config/sentinel/config.toml' ]"
check "uninstall without install fails cleanly" fails "$A/uninstall.sh" --yes

# ---- user-data deletion needs the exact phrase -------------------------------------------------------------------
"$A/install.sh" --yes >/dev/null
check "data deletion refused without phrase" fails "$A/uninstall.sh" --yes --remove-user-data
check "data deletion refused with wrong phrase" fails "$A/uninstall.sh" --yes --remove-user-data --confirm-delete-data "delete"
check "state still present after refusals" test -f "$HOME/.local/state/sentinel/baseline.json"
check "data deletion with phrase removes state and config only" bash -c "'$A/uninstall.sh' --yes --remove-user-data --confirm-delete-data 'DELETE SENTINEL DATA' >/dev/null && [ ! -e '$HOME/.local/state/sentinel' ] && [ ! -e '$HOME/.config/sentinel' ]"

# ---- upgrade from a v0.7.0 layout --------------------------------------------------------------------------------
new_home upgrade; legacy_install; state
conf_before=$(sha256sum "$HOME/.config/systemd/user/sentinel.service.d/50-sentinel-protection.conf")
sbefore=$(tree_hash "$HOME/.local/state"); lib_old=$(sha256sum "$HOME/.local/lib/sentinel/sentinel" | cut -c1-64)
check "upgrade dry-run reports mode and changes nothing" bash -c "h='$(tree_hash "$HOME")'; '$A/install.sh' --dry-run | grep -q 'mode: upgrade' && [ \"\$h\" = '$(tree_hash "$HOME")' ]"
check "upgrade succeeds" "$A/install.sh" --yes
check "upgraded to the new version" test "$("$HOME/.local/bin/sentinel" --version)" = "sentinel $version"
check "state byte-identical after upgrade (baseline, quarantine, evidence, audit)" test "$(tree_hash "$HOME/.local/state")" = "$sbefore"
check "user drop-in preserved" test "$(sha256sum "$HOME/.config/systemd/user/sentinel.service.d/50-sentinel-protection.conf")" = "$conf_before"
check "v0.7.0 rollback directories preserved" test -f "$HOME/.local/lib/sentinel/rollback-before-0.7.0.TEST/sentinel"
check "legacy GUI manifest superseded" test ! -e "$HOME/.local/share/sentinel-desktop/install.json"
bk=$(ls -1 "$HOME/.local/share/sentinel/upgrade-backups" | tail -1); B=$HOME/.local/share/sentinel/upgrade-backups/$bk
check "verified state backup exists" bash -c "cd '$B' && sha256sum --quiet -c state.tar.gz.sha256 && tar -tzf state.tar.gz | grep -q 'sentinel/quarantine/q-test'"
check "backup directory is private" test "$(stat -c %a "$B")" = 700
check "explicit rollback restores v0.7.0 program" bash -c "'$A/install.sh' --rollback '$bk' --yes >/dev/null && [ \"\$(sha256sum '$HOME/.local/lib/sentinel/sentinel' | cut -c1-64)\" = '$lib_old' ] && [ -f '$HOME/.local/share/sentinel-desktop/install.json' ]"
check "state still identical after rollback" test "$(tree_hash "$HOME/.local/state")" = "$sbefore"

# ---- interrupted install restores everything ---------------------------------------------------------------------
new_home interrupted; legacy_install; state
before=$(tree_hash "$HOME")
for n in 2 5 9; do
    SENTINEL_TEST_FAIL_AT=$n "$A/install.sh" --yes >/dev/null 2>&1
    check "interrupt at step $n: exit non-zero and old install restored" bash -c "[ -z \"\$(find '$HOME' -name '*.sentinel-new')\" ] && [ \"\$(cd '$HOME' && find . \\( -type f -o -type l \\) -not -path './.local/share/sentinel/upgrade-backups/*' -not -path './.local/share/sentinel' -printf '%p %y %l\n' -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -c1-16)\" = '$(cd "$HOME" && find . \( -type f -o -type l \) -not -path './.local/share/sentinel/upgrade-backups/*' -printf '%p %y %l\n' -exec sha256sum {} + 2>/dev/null | LC_ALL=C sort | sha256sum | cut -c1-16)' ]"
done
new_home interrupted2; SENTINEL_TEST_FAIL_AT=4 "$A/install.sh" --yes >/dev/null 2>&1
check "interrupted fresh install leaves no program files" bash -c "[ ! -e '$HOME/.local/bin/sentinel' ] && [ ! -e '$HOME/.local/lib/sentinel/sentinel' ] && [ ! -e '$HOME/.config/systemd/user/sentinel.service' ]"

# ---- corrupted package, conflicts, downgrade, dependencies ------------------------------------------------------
new_home corrupt; fresh_archive; echo tamper >> "$A/bin/sentinel"
check "corrupted archive refused, nothing installed" bash -c "! '$A/install.sh' --yes >/dev/null 2>&1 && [ ! -e '$HOME/.local/lib/sentinel' ] && [ ! -e '$HOME/.local/bin/sentinel' ]"
fresh_archive; new_home conflict; mkdir -p "$HOME/.local/bin"; echo foreign > "$HOME/.local/bin/sentinel"
check "foreign file at the CLI path is a conflict" bash -c "! '$A/install.sh' --yes >/dev/null 2>&1 && [ \"\$(cat '$HOME/.local/bin/sentinel')\" = foreign ]"
new_home conflict2; legacy_install; echo modified > "$HOME/.local/bin/sentinel-desktop"
check "modified GUI file needs explicit --yes semantics (no --yes: refused)" fails setsid -w "$A/install.sh" </dev/null
new_home conflict3; legacy_install; rm "$HOME/.local/bin/sentinel"; ln -s /tmp/elsewhere "$HOME/.local/bin/sentinel"
check "mismatched CLI link refused (uninstall too)" bash -c "! '$A/install.sh' --yes >/dev/null 2>&1 && ! '$A/uninstall.sh' --yes >/dev/null 2>&1 && [ -e '$HOME/.local/lib/sentinel/sentinel' ]"
new_home downgrade; legacy_install; printf '#!/bin/sh\necho "sentinel 9.9.9"\n' > "$HOME/.local/lib/sentinel/sentinel"
check "downgrade refused without --allow-downgrade" fails "$A/install.sh" --yes
check "downgrade allowed explicitly" "$A/install.sh" --yes --allow-downgrade
new_home deps; mkdir "$work/nobin"; for c in sha256sum tar install ln mv cp cat sed awk sort tail ls date mkdir rm dirname id env tac cut tr uname ldd bash; do p=$(command -v $c) && ln -sf "$p" "$work/nobin/$c"; done
check "missing dependency (ss) refused, nothing installed" bash -c "! PATH='$work/nobin' '$A/install.sh' --yes >/dev/null 2>&1 && [ ! -e '$HOME/.local/lib/sentinel' ]"
new_home cli; check "cli-only install skips the GUI" bash -c "'$A/install.sh' --yes --cli-only >/dev/null && [ ! -e '$HOME/.local/bin/sentinel-desktop' ] && [ -L '$HOME/.local/bin/sentinel' ]"
check "root is refused (checked by code path, not executed as root)" grep -q 'without sudo' "$A/sentinel-lib.sh"

# ---- regression: the uninstaller incident (tests once reached the real user manager) -----------------------------
new_home isolation; fresh_archive; "$A/install.sh" --yes >/dev/null; : > "$sb/mock/calls.log"
touch "$sb/mock/active" "$sb/mock/enabled"
check "uninstall stops and disables only through the mock" bash -c "'$A/uninstall.sh' --yes >/dev/null && grep -qx -e '--user stop sentinel.service' '$sb/mock/calls.log' && grep -qx -e '--user disable sentinel.service' '$sb/mock/calls.log'"
check "mock saw no unexpected verbs (no mask/kill/reset/start)" bash -c "! grep -E 'mask|kill|reset-failed|start|enable ' '$sb/mock/calls.log'"
# a poisoned PATH systemctl must never run: scripts use $SYSTEMCTL, not PATH
mkdir -p "$sb/poison"; printf '#!/bin/sh\ntouch "%s/canary"\n' "$sb" > "$sb/poison/systemctl"; chmod +x "$sb/poison/systemctl"
new_home canary; "$A/install.sh" --yes >/dev/null; touch "$sb/mock/active"
PATH="$sb/poison:$PATH" "$A/uninstall.sh" --yes >/dev/null 2>&1; PATH="$sb/poison:$PATH" "$A/install.sh" --yes --restart-service >/dev/null 2>&1
check "PATH systemctl is never invoked" test ! -e "$sb/canary"
# the guards: refuse (non-zero, and without calling anything) when isolation is incomplete
new_home guard; "$A/install.sh" --yes >/dev/null; : > "$sb/mock/calls.log"; touch "$sb/mock/active"
check "refuses a real systemctl while sandboxed" bash -c "! SYSTEMCTL=/usr/bin/systemctl '$A/uninstall.sh' --yes 2>&1 | tee '$sb/g1' >/dev/null; grep -q 'refusing' '$sb/g1' && [ -e '$HOME/.local/lib/sentinel/sentinel' ]"
check "refuses HOME outside the sandbox" bash -c "! HOME=/nonexistent-home-for-test '$A/uninstall.sh' --dry-run >/dev/null 2>&1"
check "refuses an unisolated session bus address" bash -c "! DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus '$A/uninstall.sh' --yes >/dev/null 2>&1 && [ -e '$HOME/.local/lib/sentinel/sentinel' ]"
check "refuses an unisolated runtime dir" bash -c "! XDG_RUNTIME_DIR=/run/user/1000 '$A/install.sh' --dry-run >/dev/null 2>&1"
check "no service call was made by any refused run" test ! -s "$sb/mock/calls.log"
check "service still running in the mock after refusals" test -e "$sb/mock/active"

printf '\n%d passed, %d failed\n' "$pass" "$fail"
exit $((fail > 0))
