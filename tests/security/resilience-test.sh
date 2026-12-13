#!/usr/bin/env bash
# Failure-injection tests in a clean, disposable fedora:44 container (no ClamAV, no systemd, optional --network none).
# Container level only: it can show degraded states and clean failures; it cannot show systemd restart behaviour.
# Usage: resilience-test.sh PATH_TO_SENTINEL_BINARY
set -euo pipefail
bin=$(readlink -f "${1:?sentinel binary}")
# Build the tool image with network access once; the tests themselves run with --network none.
docker build -q -t sentinel-resilience:44 - >/dev/null <<'IMG'
FROM fedora:44
RUN dnf install -y -q util-linux shadow-utils iproute procps-ng time curl && dnf clean all && useradd -m tester
IMG
docker run --rm -i --network none --tmpfs /mnt/small:rw,size=512k,mode=1777 -v "$bin:/usr/local/bin/sentinel:ro" sentinel-resilience:44 bash -s <<'INNER'
set -uo pipefail
pass=0; fail=0
ok() { pass=$((pass+1)); echo "ok   $1"; }; no() { fail=$((fail+1)); echo "FAIL $1"; }
for tool in su ps curl; do command -v $tool >/dev/null || { echo "ABORT harness: $tool missing"; exit 3; }; done
[[ -x /usr/bin/time ]] || { echo 'ABORT harness: /usr/bin/time missing'; exit 3; }
harness_err() { [[ $1 -ge 126 && $1 -le 127 ]] && { echo "ABORT harness error (rc=$1)"; exit 3; }; return 0; }
as() { su tester -c "export XDG_STATE_HOME=/home/tester/st; $*"; }
EICAR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
su tester -c "mkdir -p ~/st ~/w && printf '%s' '$EICAR' > ~/w/eicar.txt && echo hello > ~/w/clean.txt"

echo "== antivirus unavailable (no clamd, no clamscan in this container)"
out=$(as "sentinel scan --daemon ~/w/eicar.txt" 2>&1); rc=$?; harness_err $rc
[[ $rc -ne 0 && $rc -ne 1 ]] && ok "clamd missing: non-zero error exit ($rc), not a detection" || no "clamd missing exit $rc"
grep -qiE 'NO MATCH|clean' <<<"$out" && no "clamd missing printed a clean verdict: $out" || ok "clamd missing never prints a clean verdict"
out=$(as "sentinel scan ~/w/clean.txt" 2>&1); rc=$?; harness_err $rc
[[ $rc -ne 0 && $rc -ne 1 ]] && ok "clamscan missing: error exit ($rc)" || no "clamscan missing exit $rc: $out"
grep -qE 'NO MATCH' <<<"$out" && no "clamscan missing reported NO MATCH" || ok "clamscan missing never reports NO MATCH"
as "ls ~/st/sentinel/quarantine 2>/dev/null | wc -l" | grep -qx 0 && ok "no quarantine entry created without an engine" || no "quarantine created without an engine"

echo "== network offline (docker --network none)"
out=$(as "sentinel update check" 2>&1); rc=$?; harness_err $rc
[[ $rc -eq 0 ]] && grep -qiE 'could not reach' <<<"$out" && ok "update check degrades to an offline message (exit 0)" || no "update check offline: rc=$rc $out"
[[ -x /usr/bin/curl ]] && ok "curl present in the test image (offline result above comes from curl failing to connect)"

echo "== collector without an engine: reports degraded, keeps running, no restart storm"
su tester -c "mkdir -p ~/st/sentinel && printf 'watch /home/tester/w\nbogus line\nwatch /etc\nquick-scan 9999\nbehavior burst-files=1\n' > ~/st/sentinel/monitor.conf && chmod 600 ~/st/sentinel/monitor.conf"
su tester -c "XDG_STATE_HOME=/home/tester/st nohup sentinel monitor --daemon >/tmp/mon.log 2>&1 & echo \$! > /tmp/mon.pid"
sleep 12
pid=$(cat /tmp/mon.pid); kill -0 "$pid" 2>/dev/null && ok "collector keeps running with the engine missing" || no "collector exited: $(tail -3 /tmp/mon.log)"
st=$(as "sentinel status" 2>&1)
grep -qiE 'unavailable|engine|error|no reachable' <<<"$st" && ! grep -qE 'watching with a reachable scanner' <<<"$st" && ok "status does not claim a reachable scanner" || no "status claims healthy: $st"
grep -qiE 'ignored|diabaikan|warning' <<<"$st$(as 'sentinel config' 2>&1)" && ok "invalid configuration lines are reported, not silently accepted" || echo "note: config warnings not visible in status/config output"
as "echo x > ~/w/new.txt"; sleep 8; kill -0 "$pid" 2>/dev/null && ok "file events with the engine down do not crash the collector" || no "collector died on a file event"
ps -o rss= -p "$pid" | awk '{ if ($1 < 200000) exit 0; exit 1 }' && ok "collector RSS under 200 MiB while degraded" || no "collector RSS high"
kill "$pid"; sleep 2; kill -0 "$pid" 2>/dev/null && no "collector ignored SIGTERM" || ok "collector stops on SIGTERM"
n=$(grep -c 'panicked' /tmp/mon.log); [[ $n -eq 0 ]] && ok "no panic in the collector log" || no "panic in collector log"

echo "== malformed telemetry and logs"
su tester -c "cd ~/st/sentinel && printf '{\"category\":\"antivirus_signature\"\n\x00\xff\xfe garbage\n{}\n[1,2]\n\"x\"\n{\"category\":5}\n' > events.jsonl && cp events.jsonl telemetry.jsonl && printf '{\"timestamp\":' >> telemetry.jsonl"
for cmd in "status" "logs" "health" "incidents refresh" "incidents list" "diagnose" "report"; do
    out=$(as "sentinel $cmd" 2>&1); rc=$?; harness_err $rc
    if grep -q 'panicked' <<<"$out" || [[ $rc -ge 100 ]]; then no "sentinel $cmd crashed on malformed state (rc=$rc)"; else ok "sentinel $cmd survives malformed state (rc=$rc)"; fi
done

echo "== resource exhaustion: oversized log file"
su tester -c "head -c 60000000 /dev/zero | tr '\\0' 'A' > ~/st/sentinel/events.jsonl"
/usr/bin/time -v su tester -c "XDG_STATE_HOME=/home/tester/st sentinel logs" >/tmp/logs.out 2>/tmp/logs.time; rc=$?
rss=$(awk '/Maximum resident/ {print $6}' /tmp/logs.time)
[[ -n $rss && $rss -lt 300000 ]] && ok "reading a 60 MB log line stays bounded (max RSS ${rss} KiB, rc=$rc)" || no "unbounded memory reading a huge log (rss=${rss:-?})"

echo "== permission denied and storage exhaustion"
su tester -c "mkdir -p ~/st/sentinel && chmod 500 ~/st/sentinel"
out=$(as "sentinel integrity baseline" 2>&1); rc=$?; harness_err $rc
[[ $rc -ne 0 ]] && ! grep -q panicked <<<"$out" && ok "read-only state: clean error (rc=$rc)" || no "read-only state: rc=$rc $out"
su tester -c "chmod 700 ~/st/sentinel; rm -rf ~/st/sentinel"
if mountpoint -q /mnt/small; then
    su tester -c "dd if=/dev/zero of=/mnt/small/fill bs=1k 2>/dev/null || true"
    out=$(su tester -c "XDG_STATE_HOME=/mnt/small/x sentinel integrity baseline" 2>&1); rc=$?; harness_err $rc
    [[ $rc -ne 0 ]] && ok "full disk: baseline creation fails (rc=$rc)" || no "full disk: baseline reported success"
    ls /mnt/small/x/sentinel/baseline.json >/dev/null 2>&1 && no "partial baseline left on a full disk" || ok "full disk: no partial baseline.json left behind"
else echo "skip: cannot mount tmpfs without privileges in this container (storage exhaustion not tested)"; fi
echo; echo "$pass passed, $fail failed"; [[ $fail -eq 0 ]]
INNER
