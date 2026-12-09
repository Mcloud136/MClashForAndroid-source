#!/usr/bin/env bash
# UPSTREAM pin 全树校验（fail-closed）。
#   默认：校验本地 rust/core + tls-boring* 每个文件 SHA-256 与 pin 一致；
#         非白名单文件必须 sha256 == upstream_sha256；白名单集合必须与 pin 完全一致；
#         额外本地文件/缺失文件均失败。
#   --upstream DIR：额外对真实 92509db 树做全树比对（每个文件 upstream_sha256 一致；
#         上游新增文件必须已在 upstream_not_vendored 声明；若 DIR 是 git 仓库则校验 HEAD）。
# 不读密钥、不联网；只读取源码文件与 pin。
set -euo pipefail

abs_pwd() { if pwd -W >/dev/null 2>&1; then pwd -W; else pwd; fi; }
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && abs_pwd)"
PIN="$ROOT_DIR/rust/core/UPSTREAM.pin"
UPSTREAM=""
PYTHON=${PYTHON:-python3}

usage() {
  cat <<'EOF'
Usage:
  check-upstream-pin.sh [--root DIR] [--pin FILE] [--upstream DIR]
Behavior:
  default       verify local vendored tree against rust/core/UPSTREAM.pin (hashes,
                whitelist set, no unpinned/missing files)
  --upstream    additionally diff a real MClash 92509db checkout/archive against the pin
Env:
  PYTHON        python interpreter (default: python3)
Exit: 0 pass; 2 usage; 3 missing tool/file; 4 pin violation.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --root) [ $# -ge 2 ] || { echo "missing value for --root" >&2; exit 2; }; ROOT_DIR=$2; shift 2;;
    --pin) [ $# -ge 2 ] || { echo "missing value for --pin" >&2; exit 2; }; PIN=$2; shift 2;;
    --upstream) [ $# -ge 2 ] || { echo "missing value for --upstream" >&2; exit 2; }; UPSTREAM=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

command -v "$PYTHON" >/dev/null 2>&1 || { echo "check-upstream-pin: python not found: $PYTHON" >&2; exit 3; }
[ -f "$PIN" ] || { echo "check-upstream-pin: pin not found: $PIN" >&2; exit 3; }
ROOT_ABS="$(cd "$ROOT_DIR" && abs_pwd)"
PIN_ABS="$(cd "$(dirname "$PIN")" && abs_pwd)/$(basename "$PIN")"
UP_ABS=""
if [ -n "$UPSTREAM" ]; then
  [ -d "$UPSTREAM" ] || { echo "check-upstream-pin: upstream dir not found: $UPSTREAM" >&2; exit 3; }
  UP_ABS="$(cd "$UPSTREAM" && abs_pwd)"
fi

"$PYTHON" - "$ROOT_ABS" "$PIN_ABS" "$UP_ABS" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

root, pin_path, upstream = sys.argv[1:4]

def fail(message):
    print("check-upstream-pin: FAIL: " + message, file=sys.stderr)
    raise SystemExit(4)

def sha256(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()

with open(pin_path, encoding='utf-8') as handle:
    pin = json.load(handle)
if pin.get('schema') != 1:
    fail('unsupported pin schema: %r' % (pin.get('schema'),))
commit = pin.get('upstream', {}).get('commit', '')
if len(commit) != 40 or any(c not in '0123456789abcdef' for c in commit):
    fail('pin upstream.commit must be 40-hex')
roots = pin.get('roots') or {}
excluded = set(pin.get('excluded_local') or [])
files = pin.get('files') or []
whitelist = pin.get('whitelist') or []
if not roots or not files:
    fail('pin has no roots/files')

pinned = {entry['path']: entry for entry in files}
if len(pinned) != len(files):
    fail('duplicate file entries in pin')

whitelist_paths = {entry['path'] for entry in whitelist}
pin_whitelist = {entry['path'] for entry in files if entry.get('status') == 'whitelist'}
if whitelist_paths != pin_whitelist:
    fail('whitelist list and file statuses disagree')

# 1) local tree: every pinned file must exist and match.
for entry in files:
    path = os.path.join(root, *entry['path'].split('/'))
    if not os.path.isfile(path):
        fail('pinned file missing: ' + entry['path'])
    actual = sha256(path)
    if actual != entry['sha256']:
        fail('local hash mismatch: %s expected=%s actual=%s' % (entry['path'], entry['sha256'], actual))
    if entry.get('status') == 'same' and actual != entry.get('upstream_sha256'):
        fail('non-whitelist file diverges from pinned upstream: ' + entry['path'])

# 2) local tree: no unpinned files under declared roots.
seen = set()
for local_root in roots:
    base = os.path.join(root, *local_root.split('/'))
    if not os.path.isdir(base):
        fail('declared root missing: ' + local_root)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [name for name in dirnames if name != 'target']
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if rel in excluded or rel.endswith('.DS_Store'):
                continue
            seen.add(rel)
            if rel not in pinned:
                fail('unpinned local file: ' + rel)
missing = set(pinned) - seen
if missing:
    fail('pinned files not found in roots: ' + ', '.join(sorted(missing)))

# 3) optional: real upstream tree diff.
if upstream:
    git_head = None
    try:
        git_head = subprocess.check_output(
            ['git', '-C', upstream, 'rev-parse', 'HEAD'], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        git_head = None
    if git_head and git_head != commit:
        fail('upstream HEAD %s != pin commit %s' % (git_head, commit))
    for entry in files:
        up_path = os.path.join(upstream, *entry['upstream_path'].split('/'))
        if not os.path.isfile(up_path):
            fail('upstream file missing: ' + entry['upstream_path'])
        actual = sha256(up_path)
        if actual != entry.get('upstream_sha256'):
            fail('upstream hash mismatch: %s expected=%s actual=%s' % (
                entry['upstream_path'], entry.get('upstream_sha256'), actual))
    allowed_extra = set(pin.get('upstream_not_vendored') or [])
    upstream_paths = {entry['upstream_path'] for entry in files}
    for upstream_root in roots.values():
        base = os.path.join(upstream, *upstream_root.split('/'))
        if not os.path.isdir(base):
            fail('upstream root missing: ' + upstream_root)
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [name for name in dirnames if name not in ('target', '.git')]
            for name in filenames:
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, upstream).replace(os.sep, '/')
                if rel in allowed_extra:
                    continue
                if rel in upstream_paths:
                    continue
                fail('unexpected upstream file: ' + rel)

print('check-upstream-pin: OK files=%d whitelist=%d commit=%s%s' % (
    len(files), len(whitelist), commit, ' upstream=verified' if upstream else ''))
for entry in whitelist:
    print('  whitelist %s sha256=%s upstream=%s' % (
        entry['path'], entry['sha256'], entry['upstream_sha256']))
PY
