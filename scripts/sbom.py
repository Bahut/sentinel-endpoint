#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM from Cargo.lock (CLI + desktop) and desktop/package-lock.json.
Usage: sbom.py OUT.json [--commit SHA]. Deterministic: no timestamps beyond SOURCE_DATE_EPOCH, UUID derived from content.
Lists declared dependencies from the lockfiles; it does not scan binaries."""
import base64, datetime, hashlib, json, os, re, subprocess, sys, tomllib, uuid

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out = sys.argv[1]
version = tomllib.load(open(os.path.join(root, "crates/sentinel/Cargo.toml"), "rb"))["package"]["version"]
epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or subprocess.run(["git", "log", "-1", "--format=%ct"], cwd=root, capture_output=True, text=True).stdout.strip() or 0)
components, seen = [], set()

def add(c):
    key = c["purl"]
    if key not in seen:
        seen.add(key); components.append(c)

for lock, scope in (("Cargo.lock", "required"), ("desktop/src-tauri/Cargo.lock", "required")):
    for pkg in tomllib.load(open(os.path.join(root, lock), "rb"))["package"]:
        if "source" not in pkg:
            continue  # workspace members
        c = {"type": "library", "bom-ref": f"pkg:cargo/{pkg['name']}@{pkg['version']}", "name": pkg["name"], "version": pkg["version"],
             "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}", "scope": scope}
        if pkg.get("checksum"):
            c["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        add(c)
lock = json.load(open(os.path.join(root, "desktop/package-lock.json")))
for path, info in sorted(lock["packages"].items()):
    if not path or info.get("dev"):
        continue
    name = path.split("node_modules/")[-1]
    purl = "pkg:npm/" + name.replace("@", "%40", 1) + "@" + info["version"]
    c = {"type": "library", "bom-ref": purl, "name": name, "version": info["version"], "purl": purl, "scope": "required"}
    if info.get("integrity", "").startswith("sha512-"):
        c["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(info["integrity"][7:]).hex()}]
    if info.get("license"):
        c["licenses"] = [{"expression": info["license"]}] if re.search(r"[ ()]", info["license"]) else [{"license": {"id": info["license"]}}]
    add(c)
components.sort(key=lambda c: c["purl"])
bom = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "metadata": {"timestamp": datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "tools": {"components": [{"type": "application", "name": "scripts/sbom.py"}]},
                 "component": {"type": "application", "bom-ref": "sentinel", "name": "sentinel", "version": version,
                               "licenses": [{"license": {"id": "MIT"}}], "purl": f"pkg:generic/sentinel@{version}"}},
    "components": components,
}
bom["serialNumber"] = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(components, sort_keys=True)))
json.dump(bom, open(out, "w"), indent=1, sort_keys=True); open(out, "a").write("\n")
print(f"{len(components)} components -> {out}", file=sys.stderr)
