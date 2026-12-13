#!/usr/bin/env python3
"""Compare collector resource use between two SENTINEL binaries under identical, controlled workloads.
Usage: collector-bench.py LABEL=BIN [LABEL=BIN ...] [--rounds N] [--idle S] [--out file.json]
Each round starts an isolated collector (temporary state, one watched directory under HOME, real local clamd) per binary,
measures an idle phase, then a workload phase (N benign files + 3 harmless EICAR files), and reports CPU seconds, RSS and
scan completion. The production collector keeps running concurrently; numbers include that background noise equally."""
import json, os, shutil, statistics, subprocess, sys, tempfile, time

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
args = [a for a in sys.argv[1:] if "=" in a and not a.startswith("--")]
opt = lambda k, d: type(d)(sys.argv[sys.argv.index(k) + 1]) if k in sys.argv else d
rounds, idle_s, out = opt("--rounds", 2), opt("--idle", 60), opt("--out", "")
files_n = opt("--files", 300)
bins = [(a.split("=", 1)[0], a.split("=", 1)[1]) for a in args]
tick = os.sysconf("SC_CLK_TCK")

def cpu_s(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / tick
def mem(pid):
    rss = pss = 0
    for line in open(f"/proc/{pid}/smaps_rollup"):
        if line.startswith("Rss:"): rss = int(line.split()[1])
        if line.startswith("Pss:"): pss = int(line.split()[1])
    return rss, pss

def one(label, binary):
    home = os.path.expanduser("~")
    base = tempfile.mkdtemp(prefix="sentinel-perf-", dir=home); st = os.path.join(base, "state"); watched = os.path.join(base, "watched"); os.makedirs(watched)
    mon = subprocess.Popen([binary, "monitor", "--daemon", "--isolate-dir", watched], env=dict(os.environ, XDG_STATE_HOME=st), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while not os.path.isfile(os.path.join(st, "sentinel", "telemetry.jsonl")) and time.time() - t0 < 60: time.sleep(0.2)
        time.sleep(5)  # startup work (previous-boot report, first probes) is excluded from the idle measurement
        c0, w0 = cpu_s(mon.pid), time.time(); rss = []
        while time.time() - w0 < idle_s:
            rss.append(mem(mon.pid)[1]); time.sleep(1)
        idle = dict(cpu_pct=100 * (cpu_s(mon.pid) - c0) / (time.time() - w0), pss_mib=statistics.mean(rss) / 1024, peak_pss_mib=max(rss) / 1024)
        c1, w1 = cpu_s(mon.pid), time.time(); peak = 0
        for i in range(files_n):
            open(os.path.join(watched, f"doc-{i:04d}.txt"), "w").write(f"benign synthetic file {i}\n" * 20)
            if i % 20 == 0: time.sleep(0.5)
        for i in range(3): open(os.path.join(watched, f"eicar-{i}.com"), "wb").write(EICAR)
        deadline = time.time() + 120; done = None
        status = os.path.join(st, "sentinel", "collector-status.json")
        while time.time() < deadline:
            peak = max(peak, mem(mon.pid)[1])
            try: s = json.load(open(status))
            except Exception: s = {}
            if s.get("queued", 1) == 0 and not [f for f in os.listdir(watched) if f.startswith("eicar-")] and s.get("completed_scans", 0) >= 1:
                done = time.time() - w1; break
            time.sleep(0.5)
        time.sleep(3)
        work = dict(cpu_s=cpu_s(mon.pid) - c1, wall_s=time.time() - w1, drained_after_s=done, peak_pss_mib=peak / 1024,
                    completed_scans=s.get("completed_scans"), isolated_eicar=3 - len([f for f in os.listdir(watched) if f.startswith("eicar-")]))
        return dict(label=label, idle=idle, workload=work)
    finally:
        mon.terminate()
        try: mon.wait(timeout=30)
        except subprocess.TimeoutExpired: mon.kill()
        shutil.rmtree(base, ignore_errors=True)

results = []
for r in range(rounds):
    order = bins if r % 2 == 0 else bins[::-1]   # alternate order to cancel drift
    for label, binary in order:
        res = one(label, binary); res["round"] = r; results.append(res)
        print(json.dumps(res), file=sys.stderr, flush=True)
summary = {}
for label, _ in bins:
    rs = [x for x in results if x["label"] == label]
    f = lambda path: statistics.mean(eval(path, {"x": x}) for x in rs)
    summary[label] = dict(rounds=len(rs), idle_cpu_pct=f("x['idle']['cpu_pct']"), idle_pss_mib=f("x['idle']['pss_mib']"),
                          workload_cpu_s=f("x['workload']['cpu_s']"), workload_peak_pss_mib=f("x['workload']['peak_pss_mib']"),
                          drained_after_s=[x["workload"]["drained_after_s"] for x in rs], isolated_eicar=[x["workload"]["isolated_eicar"] for x in rs])
print(json.dumps(summary, indent=1))
if out: json.dump(dict(summary=summary, runs=results), open(out, "w"), indent=1)
