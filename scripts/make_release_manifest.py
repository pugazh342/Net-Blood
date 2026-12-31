"""Create a SHA256 release manifest (and optional HMAC signature).

Usage:
  python scripts/make_release_manifest.py --root . --out dist/release-manifest.json
  AI_NIDS_RELEASE_HMAC_KEY=... python scripts/make_release_manifest.py ...
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path

EXCLUDE = {'.git', '.venv', '__pycache__', 'node_modules', 'dist', '.pytest_cache'}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='.')
    ap.add_argument('--out', default='dist/release-manifest.json')
    args = ap.parse_args()
    root = Path(args.root).resolve()
    files = []
    for p in sorted(root.rglob('*')):
        if not p.is_file():
            continue
        rel = p.relative_to(root)
        if any(part in EXCLUDE for part in rel.parts):
            continue
        files.append({'path': rel.as_posix(), 'sha256': sha256(p), 'bytes': p.stat().st_size})
    manifest = {'schema': 'netblood-release-manifest-v1', 'file_count': len(files), 'files': files}
    canonical = json.dumps(manifest, sort_keys=True, separators=(',', ':')).encode()
    manifest['manifest_sha256'] = hashlib.sha256(canonical).hexdigest()
    key = os.getenv('AI_NIDS_RELEASE_HMAC_KEY', '').encode()
    if key:
        manifest['hmac_sha256'] = hmac.new(key, canonical, hashlib.sha256).hexdigest()
    out = root / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print(out)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
