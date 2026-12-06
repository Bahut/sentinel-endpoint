#!/usr/bin/env python3
"""Install or remove only the three user-level SENTINEL desktop artifacts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def owned_copy(source, destination, mode):
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent) as stage:
        with source.open("rb") as content:
            shutil.copyfileobj(content, stage)
        stage.flush()
        os.fchmod(stage.fileno(), mode)
        os.fsync(stage.fileno())
        os.link(stage.name, destination)


def interrupted(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("install", "uninstall"))
    args = parser.parse_args()
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error("jalankan sebagai pengguna desktop, tanpa sudo")
    home = Path.home()
    data = Path(os.environ.get("XDG_DATA_HOME") or home / ".local/share")
    if not data.is_absolute():
        parser.error("XDG_DATA_HOME harus absolut")
    repo = Path(__file__).resolve().parent.parent
    files = {
        "binary": (repo / "desktop/src-tauri/target/release/sentinel-desktop", home / ".local/bin/sentinel-desktop", 0o755),
        "launcher": (repo / "deploy/sentinel-desktop.desktop", data / "applications/sentinel-desktop.desktop", 0o644),
        "icon": (repo / "desktop/src-tauri/icons/icon.png", data / "icons/hicolor/128x128/apps/sentinel-desktop.png", 0o644),
    }
    manifest = data / "sentinel-desktop/install.json"
    if args.operation == "uninstall":
        if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_uid != os.getuid():
            parser.error("manifest instalasi GUI tidak ditemukan atau tidak aman")
        records = json.loads(manifest.read_text())
        if records.keys() != files.keys():
            parser.error("manifest instalasi GUI tidak cocok")
        for name, (_, path, _) in files.items():
            if records[name]["path"] != str(path):
                parser.error(f"lokasi berbeda dari manifest: {path}")
            if path.is_symlink() or path.exists() and (not path.is_file() or digest(path) != records[name]["sha256"]):
                parser.error(f"berkas berubah; tidak ada berkas yang dihapus: {path}")
        for _, path, _ in files.values():
            path.unlink(missing_ok=True)
        manifest.unlink()
        print("Ketiga artefak GUI dihapus; state dan layanan tidak disentuh.")
        return

    records = {name: {"path": str(path), "sha256": digest(source)}
               for name, (source, path, _) in files.items()}
    for path in [manifest, *(item[1] for item in files.values())]:
        if path.exists() or path.is_symlink():
            parser.error(f"menolak menimpa {path}")
    published = []
    try:
        for name, (source, path, mode) in files.items():
            owned_copy(source, path, mode)
            published.append(path)
            if digest(path) != records[name]["sha256"]:
                raise RuntimeError(f"hash instalasi tidak cocok: {path}")
        with tempfile.TemporaryDirectory() as temporary:
            record = Path(temporary) / "install.json"
            record.write_text(json.dumps(records, indent=2) + "\n")
            owned_copy(record, manifest, 0o600)
            published.append(manifest)
    except BaseException:
        for path in reversed(published):
            path.unlink(missing_ok=True)
        raise
    print(json.dumps(records, indent=2))


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    main()
