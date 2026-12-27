"""Build the Thornhook .lanius-plugin archive.

    python tools/build.py                      # unsigned archive in dist/
    python tools/build.py --sign key.pem --key-id thornhook-2026
    python tools/build.py --write-integrity    # refresh plugin/plugin.json only

The archive is deterministic: files are stored in sorted order with a fixed
timestamp, so the same sources always give the same bytes and hash.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin"
DIST = ROOT / "dist"
FIXED_TIME = (2020, 1, 1, 0, 0, 0)
SKIPPED_DIRS = {"__pycache__"}
SKIPPED_SUFFIXES = {".pyc", ".pyo"}
SHIPPED_SUFFIXES = {".py", ".js", ".css", ".html", ".json", ".yaml", ".txt"}


def package_files(root: Path = PLUGIN) -> list[str]:
    """Every file the package ships, relative to its root, in sorted order."""
    files = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in SKIPPED_DIRS for part in relative.parts):
            continue
        if path.suffix in SKIPPED_SUFFIXES:
            continue
        name = relative.as_posix()
        if path.suffix not in SHIPPED_SUFFIXES or any(part.startswith(".") for part in relative.parts):
            raise SystemExit(f"{name} does not look like a part of the plugin: remove it, or add its type to SHIPPED_SUFFIXES")
        if name != "plugin.json":
            files.append(name)
    return sorted(files)


def manifest_with_integrity(root: Path = PLUGIN) -> dict[str, Any]:
    manifest = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    manifest.pop("signature", None)
    manifest["integrity"] = {
        "files": {
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in package_files(root)
        }
    }
    return manifest


def canonical(manifest: dict[str, Any]) -> bytes:
    """The bytes a package signature covers (see Lanius plugin-packages.md)."""
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return json.dumps(unsigned, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()


def sign(manifest: dict[str, Any], key_path: Path, key_id: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{key_path} is not an Ed25519 private key")
    signed = dict(manifest)
    signed["signature"] = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "value": base64.b64encode(key.sign(canonical(manifest))).decode(),
    }
    return signed


def archive(manifest: dict[str, Any], root: Path = PLUGIN) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zipped:
        entries = [("plugin.json", (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode())]
        entries += [(name, (root / name).read_bytes()) for name in manifest["integrity"]["files"]]
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zipped.writestr(info, data)
    return buffer.getvalue()


def build(key_path: Path | None = None, key_id: str | None = None, root: Path = PLUGIN) -> tuple[Path, bytes]:
    manifest = manifest_with_integrity(root)
    if key_path is not None:
        if not key_id:
            raise SystemExit("--key-id is required with --sign")
        manifest = sign(manifest, key_path, key_id)
    data = archive(manifest, root)
    DIST.mkdir(exist_ok=True)
    target = DIST / f"{manifest['id']}-{manifest['version']}.lanius-plugin"
    target.write_bytes(data)
    return target, data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sign", type=Path, help="Ed25519 private key (PEM) to sign the manifest")
    parser.add_argument("--key-id", help="key id recorded in the signature")
    parser.add_argument("--write-integrity", action="store_true", help="only refresh plugin/plugin.json")
    args = parser.parse_args(argv)
    if args.write_integrity:
        manifest = manifest_with_integrity()
        (PLUGIN / "plugin.json").write_bytes((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode())
        print(f"updated integrity for {len(manifest['integrity']['files'])} files")
        return 0
    target, data = build(args.sign, args.key_id)
    print(f"{target.relative_to(ROOT)}  sha256 {hashlib.sha256(data).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
