#!/usr/bin/env python3
"""Write THIRD_PARTY_LICENSES.txt: every crate and npm package in the lockfiles with its SPDX license, plus the
license/notice files found in the crate sources and the installed npm packages. Usage: third-party.py OUT [--summary]"""
import glob, json, os, subprocess, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
out_path = sys.argv[1]
extra_dir = os.path.join(root, "packaging", "licenses")
# License texts the crates do not ship in their published sources, fetched from the upstream projects.
EXTRA = {"alloc-stdlib": ["alloc-stdlib.LICENSE"], "dlopen2": ["dlopen2.LICENSE"], "dlopen2_derive": ["dlopen2.LICENSE"],
         "selectors": ["selectors.MPL-2.0.txt"], "tauri-plugin": ["tauri-plugin.LICENSE-MIT", "tauri-plugin.LICENSE-APACHE-2.0"]}
linux = set()
for manifest in ("Cargo.toml", "desktop/src-tauri/Cargo.toml"):
    tree = subprocess.check_output(["cargo", "tree", "--locked", "--manifest-path", os.path.join(root, manifest), "--target",
                                    "x86_64-unknown-linux-gnu", "-e", "normal,build", "--prefix", "none", "-f", "{p}"], text=True)
    linux |= {l.split()[0] + " " + l.split()[1].lstrip("v") for l in tree.splitlines() if l.strip()}
entries, seen = [], set()
for manifest in ("Cargo.toml", "desktop/src-tauri/Cargo.toml"):
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path", os.path.join(root, manifest)],
        text=True))
    for pkg in meta["packages"]:
        if pkg["source"] is None:
            continue  # workspace members (SENTINEL itself)
        key = ("cargo", pkg["name"], pkg["version"])
        if key in seen:
            continue
        seen.add(key)
        d = os.path.dirname(pkg["manifest_path"])
        files = sorted(f for f in glob.glob(os.path.join(d, "*")) if os.path.isfile(f)
                       and os.path.basename(f).upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "UNLICENSE")))
        if not files and pkg["name"] in EXTRA:
            files = [os.path.join(extra_dir, f) for f in EXTRA[pkg["name"]]]
        entries.append((f"{pkg['name']} {pkg['version']} (crate)", pkg["license"] or "UNSPECIFIED", files, f"{pkg['name']} {pkg['version']}" in linux))
lock = json.load(open(os.path.join(root, "desktop/package-lock.json")))
for path, info in sorted(lock.get("packages", {}).items()):
    if not path or info.get("dev") or info.get("peer") and info.get("optional"):
        continue
    key = ("npm", path, info.get("version"))
    d = os.path.join(root, "desktop", path)
    files = sorted(f for f in glob.glob(os.path.join(d, "*")) if os.path.isfile(f)
                   and os.path.basename(f).upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE")))
    entries.append((f"{path.split('node_modules/')[-1]} {info.get('version')} (npm, frontend bundle)", info.get("license", "UNSPECIFIED"), files, True))
if "--summary" in sys.argv:
    print(" ".join(sorted({l for _, l, _, _ in entries})))
    sys.exit()
with open(out_path, "w") as out:
    out.write("SENTINEL third-party components\n\nSENTINEL itself is MIT licensed (see LICENSE). The binaries statically include the\n"
              "Rust crates below; the GUI embeds the production npm packages. Crates that are only built for other platforms\n"
              "(macOS, Windows, Android, UEFI) are listed for completeness; they are not part of the Linux binaries.\n\n")
    out.write("== Summary (name version : license) ==\n")
    for name, lic, _, _ in entries:
        out.write(f"{name} : {lic}\n")
    out.write("\n== License and notice texts ==\n")
    for name, lic, files, built in entries:
        out.write(f"\n---- {name} : {lic} ----\n")
        if not files:
            out.write("(MISSING: no license file found in package sources)\n" if built else
                      "(not compiled into the Linux binaries (other platforms only); license text not bundled; SPDX identifier above)\n")
        for f in files:
            out.write(f"[{os.path.basename(f)}]\n" + open(f, errors="replace").read().rstrip() + "\n")
print(len(entries), "components", file=sys.stderr)
