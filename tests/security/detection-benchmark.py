#!/usr/bin/env python3
"""Measure SENTINEL's real ClamAV/YARA integration with harmless artifacts (EICAR variants, benign files, synthetic YARA).
Results describe THIS test corpus on THIS machine; they are not malware detection rates.
Usage: detection-benchmark.py SENTINEL_BIN [--out results.json]. Uses a temporary state directory and temporary files only;
it talks to the local clamd socket (read-only use) and nothing else."""
import hashlib, io, json, os, resource, shutil, statistics, subprocess, sys, tempfile, time, zipfile, tarfile, gzip, glob, stat

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
bin_ = sys.argv[1]; out = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
root = tempfile.mkdtemp(prefix="sentinel-detect-"); state = os.path.join(root, "state"); os.makedirs(state, mode=0o700)
env = dict(os.environ, XDG_STATE_HOME=state)

def zipped(name, data):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z: z.writestr(name, data)
    return b.getvalue()
def tarred(data):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        i = tarfile.TarInfo("inner/eicar.com"); i.size = len(data); t.addfile(i, io.BytesIO(data))
    return b.getvalue()

# (name, content, expected) -- expectation follows the EICAR specification (68 bytes, optional trailing whitespace) and
# documented ClamAV archive handling; "clean" entries are negative controls.
malicious = [
    ("eicar-plain.com", EICAR, "detect"), ("eicar-crlf.txt", EICAR + b"\r\n", "detect"), ("eicar-lf.txt", EICAR + b"\n", "detect"),
    ("eicar-trailing-spaces.txt", EICAR + b"   \n", "detect"), ("eicar.zip", zipped("eicar.com", EICAR), "detect"),
    ("eicar.tar.gz", tarred(EICAR), "detect"), ("eicar.gz", gzip.compress(EICAR), "detect"),
    ("eicar-nested.zip", zipped("inner.zip", zipped("eicar.com", EICAR)), "detect"),
]
negative_controls = [
    ("eicar-truncated.txt", EICAR[:-6], "clean"), ("eicar-text-mention.txt", b"The EICAR test string is a standard harmless file.\n", "clean"),
    ("eicar-prefixed.txt", b"prefix text " + EICAR, "clean"),   # specification: the string must begin the file
]
benign = []
def add_benign(paths, limit):
    n = 0
    for p in paths:
        try:
            if os.path.isfile(p) and not os.path.islink(p) and 0 < os.path.getsize(p) < 32 * 1024 * 1024 and os.access(p, os.R_OK):
                benign.append(p); n += 1
        except OSError: pass
        if n >= limit: break
repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
add_benign(sorted(glob.glob("/usr/bin/*")), 120)
add_benign(sorted(glob.glob("/usr/lib64/*.so*")), 60)
add_benign(sorted(glob.glob("/usr/share/doc/*/*")), 60)
add_benign(sorted(glob.glob("/usr/lib/python3*/*.py")), 40)
add_benign(sorted(glob.glob(repo + "/crates/sentinel/src/*.rs") + glob.glob(repo + "/desktop/src/*.tsx")), 40)
add_benign(sorted(glob.glob("/usr/share/icons/hicolor/*/apps/*.png") + glob.glob("/usr/share/pixmaps/*")), 20)
gen = os.path.join(root, "generated"); os.makedirs(gen)
for i, size in enumerate([1, 1000, 65536, 1 << 20, 4 << 20]):
    open(os.path.join(gen, f"random-{i}.bin"), "wb").write(os.urandom(size)); benign.append(os.path.join(gen, f"random-{i}.bin"))
open(os.path.join(gen, "benign.zip"), "wb").write(zipped("readme.txt", b"hello world\n" * 100)); benign.append(os.path.join(gen, "benign.zip"))
open(os.path.join(gen, "empty-ish.txt"), "wb").write(b"\n"); benign.append(os.path.join(gen, "empty-ish.txt"))

samples = os.path.join(root, "samples"); os.makedirs(samples)
cases = []
for name, data, exp in malicious + negative_controls:
    p = os.path.join(samples, name); open(p, "wb").write(data); cases.append((p, exp, name))
for p in benign: cases.append((p, "clean", os.path.relpath(p, "/") if not p.startswith(root) else os.path.basename(p)))

def run(args):
    t0 = time.perf_counter(); r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        pr = subprocess.run([bin_] + args, env=env, capture_output=True, text=True, timeout=120)
    except subprocess.TimeoutExpired:
        pr = subprocess.CompletedProcess(args, 124, "", "TIMEOUT after 120 s")
        print("[timeout]", args[-1], file=sys.stderr, flush=True)
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return pr, time.perf_counter() - t0, (r1.ru_utime + r1.ru_stime) - (r0.ru_utime + r0.ru_stime), r1.ru_maxrss
def note(msg): print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)
note(f"scanning {len(cases)} files")
results = []
for path, exp, name in cases:
    pr, wall, cpu, rss = run(["scan", "--daemon", path])
    got = {0: "clean", 1: "detect"}.get(pr.returncode, "error")
    results.append(dict(name=name, expected=exp, got=got, wall=wall, cpu=cpu, rss_kib=rss, stderr=pr.stderr[:120] if got == "error" else ""))

def pct(vals, q): vals = sorted(vals); return vals[min(len(vals) - 1, int(round(q * (len(vals) - 1))))] if vals else None
mal = [r for r in results if r["expected"] == "detect"]; neg = [r for r in results if r["expected"] == "clean"]
summary = dict(
    corpus=dict(malicious_harmless=len(mal), negative_controls=len(negative_controls), benign_files=len(benign)),
    detected=sum(r["got"] == "detect" for r in mal), missed=[r["name"] for r in mal if r["got"] != "detect"],
    false_positives=[r["name"] for r in neg if r["got"] == "detect"], scan_errors=[r["name"] for r in results if r["got"] == "error"],
    detection_rate=sum(r["got"] == "detect" for r in mal) / len(mal),
    false_positive_rate=sum(r["got"] == "detect" for r in neg) / len(neg),
    latency_ms=dict(median=statistics.median(r["wall"] for r in results) * 1000, p95=pct([r["wall"] for r in results], .95) * 1000, max=max(r["wall"] for r in results) * 1000,
                    detect_median=statistics.median(r["wall"] for r in mal) * 1000),
    cpu_ms_median=statistics.median(r["cpu"] for r in results) * 1000, max_rss_mib=max(r["rss_kib"] for r in results) / 1024,
)

note("scan phase done")
# one-shot clamscan engine (loads the whole signature database in every process) on a few files, for comparison
oneshot = []
for path, exp, name in [c for c in cases if c[1] == "detect"][:2] + [c for c in cases if c[1] == "clean"][:1]:
    pr, wall, cpu, rss = run(["scan", path]); oneshot.append(dict(name=name, expected=exp, got={0: "clean", 1: "detect"}.get(pr.returncode, "error"), wall_s=round(wall, 1), cpu_s=round(cpu, 1), rss_mib=round(rss / 1024)))
summary["clamscan_oneshot"] = oneshot

# quarantine inspection after the scan phase: modes, ownership, bytes
vault = os.path.join(state, "sentinel", "quarantine")
checks = []
for d in sorted(glob.glob(os.path.join(vault, "q-*"))):
    st = os.stat(d); sm = os.stat(os.path.join(d, "sample"))
    data = open(os.path.join(d, "sample"), "rb").read()
    checks.append(dict(dir_mode=oct(stat.S_IMODE(st.st_mode)), sample_mode=oct(stat.S_IMODE(sm.st_mode)), owner_is_user=st.st_uid == os.getuid(),
                       members=sorted(os.listdir(d)), sample_sha256_prefix=hashlib.sha256(data).hexdigest()[:12]))
summary["quarantine_entries"] = len(checks)
summary["quarantine_private_and_non_executable"] = all(c["dir_mode"] == "0o700" and c["sample_mode"] == "0o600" and c["owner_is_user"] for c in checks)
summary["originals_untouched"] = all(os.path.exists(p) for p, e, n in cases)

note('quarantine inspected')
# YARA on synthetic fixtures
yd = os.path.join(root, "yara"); os.makedirs(yd)
rule = os.path.join(yd, "rule.yar"); open(rule, "w").write('rule Synthetic_Marker { strings: $m = "SENTINEL-SYNTHETIC-MARKER-7f3a" condition: $m }\n')
hits = 0; fps = 0
for i in range(5):
    p = os.path.join(yd, f"marked-{i}.txt"); open(p, "w").write(f"line {i}\nSENTINEL-SYNTHETIC-MARKER-7f3a\n")
    pr, *_ = run(["scan", "--daemon", p, "--yara-rules", rule]); hits += "YARA OBSERVATION" in pr.stdout
for p in benign[:25]:
    pr, *_ = run(["scan", "--daemon", p, "--yara-rules", rule]); fps += "YARA OBSERVATION" in pr.stdout
summary["yara"] = dict(marked_files=5, matched=hits, benign_checked=25, false_matches=fps)

note('yara done')
# watcher isolation latency (real monitor, isolated state, temp directory under HOME)
lat = []; iso_ok = []
home = os.path.expanduser("~")
for trial in range(5):
    base = tempfile.mkdtemp(prefix="sentinel-iso-", dir=home); st = os.path.join(base, "state"); watched = os.path.join(base, "dl"); os.makedirs(watched)
    mon = subprocess.Popen([bin_, "monitor", "--daemon", "--isolate-dir", watched], env=dict(os.environ, XDG_STATE_HOME=st), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while not os.path.isfile(os.path.join(st, "sentinel", "telemetry.jsonl")):
            if time.time() - t0 > 40: break
            time.sleep(0.1)
        src = os.path.join(watched, "eicar.txt"); t1 = time.perf_counter(); open(src, "wb").write(EICAR)
        events = os.path.join(st, "sentinel", "events.jsonl")
        while time.perf_counter() - t1 < 65:
            if not os.path.exists(src) and os.path.exists(events) and '"isolated":true' in open(events).read(): break
            time.sleep(0.02)
        dt = time.perf_counter() - t1
        done = not os.path.exists(src)
        lat.append(dt if done else None)
        qd = glob.glob(os.path.join(st, "sentinel", "quarantine", "q-*"))
        if qd:
            d = qd[0]; mem = sorted(os.listdir(d)); o = os.path.join(d, "original")
            iso_ok.append(done and "isolated" in mem and os.path.exists(o) and not (os.stat(o).st_mode & 0o111) and hashlib.sha256(open(o, "rb").read()).hexdigest() == hashlib.sha256(EICAR).hexdigest())
        else: iso_ok.append(False)
    finally:
        mon.terminate(); mon.wait(timeout=20); shutil.rmtree(base, ignore_errors=True)
good = [x for x in lat if x is not None]
summary["isolation"] = dict(trials=5, isolated=len(good), latency_s=dict(median=statistics.median(good) if good else None, max=max(good) if good else None, min=min(good) if good else None),
                            verified_exact_non_executable=sum(iso_ok))

try:
    import datetime
    hdr = open("/var/lib/clamav/daily.cld", "rb").read(512).decode("latin1").split(":")
    built = datetime.datetime.strptime(hdr[1], "%d %b %Y %H-%M %z")
    summary["database"] = dict(version=int(hdr[2]), age_hours=round((datetime.datetime.now(datetime.timezone.utc) - built).total_seconds() / 3600, 1))
except Exception as e: summary["database"] = dict(error=str(e)[:80])
shutil.rmtree(root, ignore_errors=True)
print(json.dumps(summary, indent=1))
if out: json.dump(dict(summary=summary, cases=results), open(out, "w"), indent=1)
sys.exit(0 if not summary["false_positives"] and not summary["scan_errors"] else 1)
