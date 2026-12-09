#!/usr/bin/env bash
# 生成发布构建记录（JSON，只读取产物/元数据；不读任何 secret）。
# 字段：tag/commit、UPSTREAM pin/白名单、panel/core SHA-256、BoringSSL api/revision/双 sha、
#      工具链、release 证书 SHA-256（公开值）、SBOM/源包 SHA、host 类型、secret 类别（yes/no）。
# --strict：要求 tag、干净工作区、pin 校验通过、panel stamp、BoringSSL stamp、core/panel libs、
#           SBOM、证书 SHA 全部存在；否则返回 3。
set -euo pipefail

abs_pwd() { if pwd -W >/dev/null 2>&1; then pwd -W; else pwd; fi; }
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON=${PYTHON:-python3}
TAG=""
OUT=""
CERT=""
SBOM=""
SOURCE_PACKAGE=""
PANEL_STAMP=""
SECRET_STEPS="none"
STRICT=0

usage() {
  cat <<'EOF'
Usage:
  scripts/build-record.sh [--tag TAG] [--out FILE] [--cert-sha256 HEX] [--sbom FILE]
    [--source-package FILE] [--panel-stamp FILE] [--secret-steps LIST] [--strict]
Env: PYTHON
Secret steps (categories only): none | panel,apk-keystore,update-signing,release-token,gitee-token
Default output: docs/release/build-record-<tag|untagged>.json
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --tag) [ $# -ge 2 ] || { echo "missing --tag" >&2; exit 2; }; TAG=$2; shift 2;;
    --out) [ $# -ge 2 ] || { echo "missing --out" >&2; exit 2; }; OUT=$2; shift 2;;
    --cert-sha256) [ $# -ge 2 ] || { echo "missing --cert-sha256" >&2; exit 2; }; CERT=$2; shift 2;;
    --sbom) [ $# -ge 2 ] || { echo "missing --sbom" >&2; exit 2; }; SBOM=$2; shift 2;;
    --source-package) [ $# -ge 2 ] || { echo "missing --source-package" >&2; exit 2; }; SOURCE_PACKAGE=$2; shift 2;;
    --panel-stamp) [ $# -ge 2 ] || { echo "missing --panel-stamp" >&2; exit 2; }; PANEL_STAMP=$2; shift 2;;
    --secret-steps) [ $# -ge 2 ] || { echo "missing --secret-steps" >&2; exit 2; }; SECRET_STEPS=$2; shift 2;;
    --strict) STRICT=1; shift;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

command -v "$PYTHON" >/dev/null 2>&1 || { echo "build-record: python not found: $PYTHON" >&2; exit 3; }
ROOT_ABS="$(cd "$ROOT_DIR" && abs_pwd)"
if [ -z "$OUT" ]; then
  slug="${TAG:-untagged}"
  OUT="$ROOT_ABS/docs/release/build-record-$slug.json"
fi
mkdir -p "$(dirname "$OUT")"

export BR_ROOT="$ROOT_ABS"
export BR_OUT="$OUT"
export BR_TAG="$TAG"
export BR_CERT="$CERT"
export BR_SBOM="$SBOM"
export BR_SOURCE_PACKAGE="$SOURCE_PACKAGE"
export BR_PANEL_STAMP="$PANEL_STAMP"
export BR_SECRET_STEPS="$SECRET_STEPS"
export BR_STRICT="$STRICT"
export BR_PYTHON="$PYTHON"

"$PYTHON" - <<'PY'
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import datetime, timezone

root = os.environ['BR_ROOT']
out = os.environ['BR_OUT']
tag = os.environ['BR_TAG']
cert = os.environ['BR_CERT']
sbom_arg = os.environ['BR_SBOM']
source_package_arg = os.environ['BR_SOURCE_PACKAGE']
panel_stamp_arg = os.environ['BR_PANEL_STAMP']
secret_steps = os.environ['BR_SECRET_STEPS']
strict = os.environ['BR_STRICT'] == '1'

def fail(message, code=4):
    print('build-record: FAIL: ' + message, file=sys.stderr)
    raise SystemExit(code)

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()

def rel(path):
    try:
        value = os.path.relpath(path, root).replace(os.sep, '/')
        return value if not value.startswith('..') else os.path.basename(path)
    except Exception:
        return os.path.basename(path)

def read_kv(path):
    data = {}
    for line in open(path, encoding='utf-8').read().splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        data[key.strip()] = value
    return data

def run_version(command, pattern):
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=20)
    except Exception:
        return ''
    text = (proc.stdout or '') + '\n' + (proc.stderr or '')
    match = re.search(pattern, text)
    return match.group(1) if match else ''

missing = []
tag_value = tag
commit = subprocess.check_output(['git', '-C', root, 'rev-parse', 'HEAD'], text=True).strip()
if not tag_value:
    try:
        tag_value = subprocess.check_output(
            ['git', '-C', root, 'describe', '--tags', '--always'],
            text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        tag_value = 'untagged'
    if strict:
        missing.append('tag')
dirty_text = subprocess.check_output(['git', '-C', root, 'status', '--porcelain'], text=True)
git_dirty = bool(dirty_text.strip())
if strict and git_dirty:
    missing.append('clean_worktree')

pin_path = os.path.join(root, 'rust', 'core', 'UPSTREAM.pin')
if not os.path.isfile(pin_path):
    fail('UPSTREAM.pin missing', 3)
pin = json.loads(open(pin_path, encoding='utf-8').read())
upstream = {
    'pin_file': rel(pin_path),
    'pin_sha256': sha256_file(pin_path),
    'commit': pin.get('upstream', {}).get('commit', ''),
    'base_commit': pin.get('upstream', {}).get('base_commit', ''),
    'tls_source_commit': pin.get('upstream', {}).get('tls_source_commit', ''),
    'files': len(pin.get('files') or []),
    'whitelist': [{'path': w['path'], 'sha256': w['sha256']} for w in pin.get('whitelist') or []],
}
if strict:
    check = subprocess.run(
        [os.environ.get('BR_PYTHON', 'python3'), os.path.join(root, 'scripts', 'check-upstream-pin.sh')],
        capture_output=True, text=True)
    if check.returncode != 0:
        missing.append('upstream_pin_check')
        print(check.stdout + check.stderr, file=sys.stderr)

bssl_pin_path = os.path.join(root, 'scripts', 'boringssl-source.pin')
if not os.path.isfile(bssl_pin_path):
    fail('scripts/boringssl-source.pin missing', 3)
bssl_pin = read_kv(bssl_pin_path)
bssl = {
    'source_pin': rel(bssl_pin_path),
    'source_pin_sha256': sha256_file(bssl_pin_path),
    'api': bssl_pin.get('api', ''),
    'chromium_version': bssl_pin.get('chromium_version', ''),
    'chromium_tag': bssl_pin.get('chromium_tag', ''),
    'source_commit': bssl_pin.get('bssl_commit', ''),
    'mirror': bssl_pin.get('mirror', ''),
    'artifacts': {},
}
for abi in ('arm64-v8a', 'x86_64'):
    stamp_path = os.path.join(root, 'third_party', 'boringssl', 'android-' + abi, 'lib', 'bssl-stamp.txt')
    if not os.path.isfile(stamp_path):
        missing.append('bssl_stamp_' + abi)
        continue
    stamp = read_kv(stamp_path)
    bssl['artifacts'][abi] = {
        'stamp': rel(stamp_path),
        'api': stamp.get('api', ''),
        'revision': stamp.get('revision', ''),
        'chromium': stamp.get('chromium', ''),
        'lib_sha256': stamp.get('lib_sha256', ''),
        'crypto_sha256': stamp.get('crypto_sha256', ''),
    }

panel = {'stamp': None, 'stamp_sha256': None, 'abis': {}}
panel_stamp = panel_stamp_arg
if not panel_stamp:
    candidate = os.path.join(root, 'core-android', 'build', 'panel-stamp.txt')
    if os.path.isfile(candidate):
        panel_stamp = candidate
if panel_stamp and os.path.isfile(panel_stamp):
    panel['stamp'] = rel(panel_stamp)
    panel['stamp_sha256'] = sha256_file(panel_stamp)
    for line in open(panel_stamp, encoding='utf-8').read().splitlines():
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) == 2:
            panel['abis'][parts[0]] = parts[1]
else:
    if strict:
        missing.append('panel_stamp')

artifacts = {}
for abi in ('arm64-v8a', 'x86_64'):
    artifacts[abi] = {}
    for name in ('libmclash_core.so', 'libmclash_panel.so', 'libmclash_update.so'):
        path = os.path.join(root, 'core-android', 'src', 'main', 'jniLibs', abi, name)
        if os.path.isfile(path):
            artifacts[abi][name] = sha256_file(path)
        elif strict:
            missing.append('jni_' + abi + '_' + name)

libs_toml = open(os.path.join(root, 'gradle', 'libs.versions.toml'), encoding='utf-8').read()
agp_match = re.search(r'^agp = "([^"]+)"', libs_toml, re.M)
ndk_version = os.environ.get('SBOM_NDK_VERSION', '')
if not ndk_version and os.environ.get('ANDROID_NDK_HOME'):
    source_props = os.path.join(os.environ['ANDROID_NDK_HOME'], 'source.properties')
    if os.path.isfile(source_props):
        ndk_version = read_kv(source_props).get('Pkg.Revision', '')
ndk_version = ndk_version or '30.0.16248370'
gradle_version = run_version(['gradle', '--version'], r'^Gradle ([^\s]+)') or run_version(
    [os.path.join(root, 'gradlew'), '--version'], r'^Gradle ([^\s]+)') or 'unknown'
toolchain = {
    'ndk': ndk_version,
    'jdk': run_version(['java', '-version'], r'version "([^"]+)"'),
    'gradle': gradle_version,
    'agp': agp_match.group(1) if agp_match else '',
    'rustc': run_version(['rustc', '--version'], r'rustc ([0-9][^\s]*)'),
    'cargo': run_version(['cargo', '--version'], r'cargo ([0-9][^\s]*)'),
    'cmake': run_version(['cmake', '--version'], r'cmake version ([^\s]+)'),
}

if cert and not re.fullmatch(r'[0-9A-Fa-f]{64}', cert):
    fail('--cert-sha256 must be 64-hex')
release_cert = cert.lower() if cert else None
if strict and not release_cert:
    missing.append('release_cert_sha256')

sbom_path = sbom_arg
if not sbom_path:
    sbom_dir = os.path.join(root, 'sbom')
    candidates = []
    if os.path.isdir(sbom_dir):
        for name in os.listdir(sbom_dir):
            if name.endswith('.cdx.json'):
                candidates.append(os.path.join(sbom_dir, name))
    if candidates:
        sbom_path = max(candidates, key=os.path.getmtime)
sbom = None
if sbom_path:
    if not os.path.isfile(sbom_path):
        fail('SBOM not found: ' + sbom_path)
    sbom = {'path': rel(sbom_path), 'sha256': sha256_file(sbom_path)}
elif strict:
    missing.append('sbom')

source_package = None
if source_package_arg:
    if not os.path.isfile(source_package_arg):
        fail('source package not found: ' + source_package_arg)
    source_package = {'path': rel(source_package_arg), 'sha256': sha256_file(source_package_arg)}

allowed_secret_steps = {'none', 'panel', 'apk-keystore', 'update-signing', 'release-token', 'gitee-token'}
secret_list = [item.strip() for item in secret_steps.split(',') if item.strip()]
unknown = [item for item in secret_list if item not in allowed_secret_steps]
if unknown:
    fail('unknown --secret-steps values: ' + ','.join(unknown))
if not secret_list or secret_list == ['none']:
    secret_used = False
else:
    secret_used = True

record = {
    'schema': 1,
    'generated_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
    'tag': tag_value,
    'commit': commit,
    'git_dirty': git_dirty,
    'upstream': upstream,
    'boring_ssl': bssl,
    'panel': panel,
    'artifacts': artifacts,
    'toolchain': toolchain,
    'release_cert_sha256': release_cert,
    'sbom': sbom,
    'source_package': source_package,
    'host': {
        'type': platform.system().lower(),
        'machine': platform.machine(),
        'platform': platform.platform(),
    },
    'secret_used': secret_used,
    'secret_steps': secret_list or ['none'],
    'complete': not missing,
    'missing': sorted(set(missing)),
}
body = json.dumps(record, indent=2, ensure_ascii=False) + '\n'
with open(out, 'w', encoding='utf-8', newline='\n') as handle:
    handle.write(body)
record_sha = hashlib.sha256(body.encode('utf-8')).hexdigest()
with open(out + '.sha256', 'w', encoding='utf-8', newline='\n') as handle:
    handle.write(record_sha + '  ' + os.path.basename(out) + '\n')
print('build-record: ' + ('OK' if not missing else 'INCOMPLETE') + ' file=' + rel(out))
print('  sha256=' + record_sha)
print('  complete=' + str(not missing) + ' missing=' + (','.join(sorted(set(missing))) or 'none'))
if strict and missing:
    raise SystemExit(3)
PY

echo "== output =="
ls -l "$OUT" "$OUT.sha256"
