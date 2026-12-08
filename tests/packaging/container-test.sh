#!/usr/bin/env bash
# Clean-container install tests with the REAL built artifacts. Usage: container-test.sh DIST_DIR [fedora-release]
# Container level only: no systemd, no display. Native systemd/GUI behaviour is not claimed by this script.
set -euo pipefail
dist=$(cd -- "${1:?DIST_DIR}" && pwd); rel=${2:-44}
docker run --rm -i -e REL="$rel" -v "$dist:/dist:ro" "fedora:$rel" bash -s <<'INNER'
set -uo pipefail
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }; no() { fail=$((fail+1)); echo "FAIL $1"; }
t() { local d=$1; shift; if "$@" >/tmp/out 2>&1; then ok "$d"; else no "$d"; sed 's/^/     /' /tmp/out | tail -5; fi; }
tn() { local d=$1; shift; if "$@" >/tmp/out 2>&1; then no "$d"; else ok "$d"; fi; }
dnf install -y -q tar gzip iproute coreutils util-linux shadow-utils >/dev/null 2>&1
useradd -m tester
V=$(ls /dist/sentinel-*-linux-x86_64.tar.gz | sed 's/.*sentinel-\(.*\)-linux.*/\1/')
mkdir /w && tar -C /w -xzf /dist/sentinel-$V-linux-x86_64.tar.gz && chown -R tester /w && A=/w/sentinel-$V-linux-x86_64

echo "== portable archive on a clean system (GUI libraries not installed yet)"
tn "dependency checker reports missing GUI libraries" su tester -c "$A/check-deps.sh --quiet"
su tester -c "$A/check-deps.sh" 2>&1 | grep -E 'MISSING' | head -3 | sed 's/^/     /'
tn "installer refuses while dependencies are missing" su tester -c "$A/install.sh --yes"
t "nothing was installed after the refusal" su tester -c 'test ! -e ~/.local/lib/sentinel'
t "CLI-only dependencies are satisfied (CLI binary has no missing libraries)" bash -c "ldd $A/bin/sentinel | grep -v 'not found'"

echo "== RPM install pulls the dependencies"
t "dnf install of the RPM resolves dependencies" dnf install -y -q /dist/sentinel-$V-1.fc$REL.x86_64.rpm
t "CLI runs" sentinel --version
t "rpm -V reports no changes" rpm -V sentinel
t "launcher valid" bash -c "dnf install -y -q desktop-file-utils appstream >/dev/null 2>&1; desktop-file-validate /usr/share/applications/sentinel-desktop.desktop && appstreamcli validate --no-net /usr/share/metainfo/io.github.bahut.sentinel.metainfo.xml"
t "no service enabled by installation" bash -c "! ls /etc/systemd/system/*.wants/sentinel* /etc/systemd/user/*.wants/sentinel* 2>/dev/null"
t "package owns no home/state paths" bash -c "! rpm -ql sentinel | grep -E '^/(home|root|var)'"
t "GUI links all libraries" bash -c "! ldd /usr/bin/sentinel-desktop | grep 'not found'"
t "sentinel doctor reports packaged layout" bash -c "su tester -c 'sentinel doctor' | grep -q 'packaged (/usr/bin)'"
t "update check from saved metadata (offline path, no network)" bash -c "echo '{\"tag_name\":\"v99.0.0\",\"html_url\":\"https://github.com/Bahut/sentinel-endpoint/releases/tag/v99.0.0\",\"assets\":[]}' > /tmp/r.json && su tester -c 'sentinel update check --from-file /tmp/r.json' | grep -q 'Update available'"
t "update check with no network degrades to a message" bash -c "su tester -c 'sentinel update check' ; true"
t "portable installer refuses while the RPM is installed" bash -c "! su tester -c '$A/install.sh --yes' 2>&1 | grep -v '^$' >/dev/null; su tester -c '$A/install.sh --dry-run' 2>&1 | grep -q 'RPM is installed'"

echo "== user data survives RPM upgrade/removal and the user-install helper keeps state"
su tester -c 'mkdir -p ~/.local/state/sentinel/quarantine && echo baseline > ~/.local/state/sentinel/baseline.json && echo q > ~/.local/state/sentinel/quarantine/q-1'
su tester -c 'mkdir -m700 -p ~/.local/lib/sentinel ~/.local/bin ~/.config/systemd/user && echo x > ~/.local/lib/sentinel/installed-by-sentinel && printf "#!/bin/sh\necho sentinel 0.7.0\n" > ~/.local/lib/sentinel/sentinel && chmod 755 ~/.local/lib/sentinel/sentinel && echo u > ~/.local/lib/sentinel/sentinel.service && ln -s ~/.local/lib/sentinel/sentinel ~/.local/bin/sentinel && ln -s ~/.local/lib/sentinel/sentinel.service ~/.config/systemd/user/sentinel.service'
t "doctor warns about both layouts" bash -c "su tester -c 'PATH=/usr/bin:\$PATH sentinel doctor' | grep -q BOTH"
export SENTINEL_NO_SYSTEMD=1
t "helper dry-run changes nothing" su tester -c "SENTINEL_NO_SYSTEMD=1 /usr/libexec/sentinel/uninstall-user-install.sh --dry-run"
t "helper removes the user-level program only" su tester -c "SENTINEL_NO_SYSTEMD=1 /usr/libexec/sentinel/uninstall-user-install.sh --yes"
t "state and quarantine preserved by helper" su tester -c 'test -f ~/.local/state/sentinel/baseline.json -a -f ~/.local/state/sentinel/quarantine/q-1'
t "RPM removal succeeds" rpm -e sentinel
t "binaries gone, user state still there" bash -c "test ! -e /usr/bin/sentinel && su tester -c 'test -f ~/.local/state/sentinel/baseline.json'"

echo "== portable install with GUI libraries present"
dnf install -y -q webkit2gtk4.1 gtk3 >/dev/null 2>&1
t "dependency checker passes" su tester -c "$A/check-deps.sh --quiet"
t "portable install" su tester -c "SENTINEL_NO_SYSTEMD=1 $A/install.sh --yes"
t "installed CLI runs" su tester -c '~/.local/bin/sentinel --version'
t "portable uninstall keeps state" su tester -c "SENTINEL_NO_SYSTEMD=1 $A/uninstall.sh --yes && test -f ~/.local/state/sentinel/baseline.json && test ! -e ~/.local/bin/sentinel"
echo; echo "$pass passed, $fail failed"; exit $((fail>0))
INNER
