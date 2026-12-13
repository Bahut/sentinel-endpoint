#!/usr/bin/env python3
"""Configurable stability (soak) test for the SENTINEL collector, optionally with the desktop GUI.

Runs an ISOLATED collector (temporary state, one watched directory under HOME, real local clamd) for a chosen duration
while a synthetic workload creates benign files and, now and then, harmless EICAR files. Every SAMPLE seconds it appends
one JSON line (CPU, RSS/PSS, threads, open fds, state-directory size, event-log size) to a persistent log; every
CHECKPOINT seconds it prints a trend report. SIGINT/SIGTERM stop the run cleanly and the summary reports the duration that
was actually completed. Short runs prove nothing about long-term stability.

Usage: soak.py BIN [--minutes M] [--sample S] [--checkpoint S] [--log DIR] [--gui GUI_BIN] [--approved-long]
A run longer than 15 minutes is refused unless --approved-long is given: such runs need the maintainer's approval.
The production collector is only observed (read-only /proc sampling), never touched."""
import json, os, shutil, signal, subprocess, sys, tempfile, time

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
arg = lambda k, d: type(d)(sys.argv[sys.argv.index(k) + 1]) if k in sys.argv else d
binary = sys.argv[1]; minutes = arg("--minutes", 10.0); sample = arg("--sample", 10); checkpoint = arg("--checkpoint", 300)
logdir = arg("--log", os.path.expanduser("~/sentinel-build/soak")); gui = arg("--gui", "")
if minutes > 15 and "--approved-long" not in sys.argv:
    sys.exit("refusing: runs longer than 15 minutes need explicit maintainer approval (--approved-long)")
os.makedirs(logdir, exist_ok=True)
stamp = time.strftime("%Y%m%d-%H%M%S"); logpath = os.path.join(logdir, f"soak-{stamp}.jsonl"); sumpath = os.path.join(logdir, f"soak-{stamp}-summary.json")
tick = os.sysconf("SC_CLK_TCK"); stop = False
def halt(*_):
    global stop; stop = True
signal.signal(signal.SIGINT, halt); signal.signal(signal.SIGTERM, halt)

def proc(pid):
    try:
        f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
        pss = rss = 0
        for line in open(f"/proc/{pid}/smaps_rollup"):
            if line.startswith("Pss:"): pss = int(line.split()[1])
            if line.startswith("Rss:"): rss = int(line.split()[1])
        return dict(cpu_s=(int(f[11]) + int(f[12])) / tick, threads=int(f[17]), pss_kib=pss, rss_kib=rss, fds=len(os.listdir(f"/proc/{pid}/fd")))
    except (OSError, IndexError, ValueError):
        return None
def tree_bytes(path):
    n = 0
    for root, _, files in os.walk(path):
        for name in files:
            try: n += os.path.getsize(os.path.join(root, name))
            except OSError: pass
    return n
def slope(points):  # least-squares slope of (t, y) in y per hour
    n = len(points)
    if n < 3: return None
    mt = sum(t for t, _ in points) / n; my = sum(y for _, y in points) / n
    den = sum((t - mt) ** 2 for t, _ in points)
    return None if den == 0 else 3600 * sum((t - mt) * (y - my) for t, y in points) / den

base = tempfile.mkdtemp(prefix="sentinel-soak-", dir=os.path.expanduser("~")); state = os.path.join(base, "state"); watched = os.path.join(base, "watched"); os.makedirs(watched)
env = dict(os.environ, XDG_STATE_HOME=state)
coll = subprocess.Popen([binary, "monitor", "--daemon", "--isolate-dir", watched], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
guip = subprocess.Popen([gui], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) if gui else None
prod = subprocess.run(["systemctl", "--user", "show", "sentinel.service", "-p", "MainPID", "--value"], capture_output=True, text=True).stdout.strip()  # read-only
start = time.time(); deadline = start + minutes * 60; nxt_ck = start + checkpoint; files = 0; eicars = 0; samples = []; crashed = None
print(f"soak: {minutes} min, sampling every {sample}s, log {logpath}", flush=True)
with open(logpath, "a") as log:
    n = 0
    while not stop and time.time() < deadline:
        t = time.time() - start
        if coll.poll() is not None: crashed = f"collector exited with {coll.returncode} at {t:.0f}s"; break
        if guip and guip.poll() is not None: crashed = f"GUI exited with {guip.returncode} at {t:.0f}s"; break
        # workload: ~5 benign files every sample tick, a rolling window of 500 kept; an EICAR every ~5 minutes
        for _ in range(5):
            files += 1; open(os.path.join(watched, f"w-{files:07d}.txt"), "w").write(f"synthetic {files}\n" * 10)
        old = sorted(os.listdir(watched))
        for name in old[:-500]:
            try: os.unlink(os.path.join(watched, name))
            except OSError: pass
        if n % max(1, int(300 / sample)) == 3:
            eicars += 1; open(os.path.join(watched, f"eicar-{eicars}.com"), "wb").write(EICAR)
        rec = dict(t=round(t, 1), collector=proc(coll.pid), gui=proc(guip.pid) if guip else None,
                   production=proc(int(prod)) if prod.isdigit() and int(prod) > 0 else None, state_bytes=tree_bytes(state),
                   events_bytes=os.path.getsize(os.path.join(state, "sentinel", "events.jsonl")) if os.path.exists(os.path.join(state, "sentinel", "events.jsonl")) else 0,
                   files_created=files, eicar_created=eicars)
        log.write(json.dumps(rec) + "\n"); log.flush(); os.fsync(log.fileno()); samples.append(rec); n += 1
        if time.time() >= nxt_ck:
            nxt_ck += checkpoint
            pts = [(r["t"], r["collector"]["pss_kib"] / 1024) for r in samples if r["collector"]]
            print(f"[{t/60:5.1f} min] collector PSS {pts[-1][1]:.1f} MiB, trend {slope(pts[len(pts)//4:]) or 0:+.2f} MiB/h, fds {samples[-1]['collector']['fds']}, state {samples[-1]['state_bytes']//1024} KiB", flush=True)
        time.sleep(max(0.0, sample - ((time.time() - start) - t)))
done = time.time() - start
for p in (guip, coll):
    if p and p.poll() is None:
        p.terminate()
        try: p.wait(timeout=30)
        except subprocess.TimeoutExpired: p.kill()
isolated = sum(1 for _ in os.scandir(os.path.join(state, "sentinel", "quarantine"))) if os.path.isdir(os.path.join(state, "sentinel", "quarantine")) else 0
col = [(r["t"], r["collector"]["pss_kib"] / 1024) for r in samples if r["collector"]]
half = col[len(col) // 2:] if col else []
summary = dict(requested_minutes=minutes, completed_seconds=round(done), completed_fraction=round(done / (minutes * 60), 3), interrupted=bool(stop), crashed=crashed, samples=len(samples),
               collector_pss_mib=dict(first=col[0][1] if col else None, last=col[-1][1] if col else None, max=max((y for _, y in col), default=None), trend_mib_per_hour_second_half=slope(half)),
               collector_cpu_s=(samples[-1]["collector"]["cpu_s"] if samples and samples[-1]["collector"] else None),
               fds=dict(first=samples[0]["collector"]["fds"] if samples and samples[0]["collector"] else None, last=samples[-1]["collector"]["fds"] if samples and samples[-1]["collector"] else None),
               files_created=files, eicar_created=eicars, quarantine_entries=isolated,
               gui_pss_mib_last=(samples[-1]["gui"]["pss_kib"] / 1024 if samples and samples[-1]["gui"] else None),
               note="A run of this length proves nothing about long-term stability." if done < 3600 else "")
json.dump(summary, open(sumpath, "w"), indent=1); print(json.dumps(summary, indent=1), flush=True)
shutil.rmtree(base, ignore_errors=True)
sys.exit(1 if crashed else 0)
