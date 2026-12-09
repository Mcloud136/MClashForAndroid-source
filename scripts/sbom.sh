#!/usr/bin/env bash
# CycloneDX 1.5 SBOM 生成 + fail-closed 校验（W5a）。
# - 输入：cargo metadata（--locked）+ Gradle releaseRuntimeClasspath 依赖树 + BoringSSL 产物 stamp；
# - 输出：sbom/mclash-android-<version>.cdx.json（无绝对路径）+ .sha256 + validation.txt；
# - 原始输入保留在 sbom/raw/（可能含本机绝对路径，不用于发布）；
# - 校验：vendored 官方 bom-1.5 schema（scripts/sbom/schema/）+ jsonschema 固定版本；
#   jsonschema 缺失即 fail-closed（受控机要求见 项目 W5 文档）。
# 不读密钥；不联网（除生成依赖所需的 Gradle/Cargo 解析）。
set -euo pipefail

abs_pwd() { if pwd -W >/dev/null 2>&1; then pwd -W; else pwd; fi; }
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${SBOM_OUT:-$ROOT_DIR/sbom}"
PYTHON=${PYTHON:-python3}
GRADLE_CMD=${GRADLE_CMD:-}
NDK_VERSION=${SBOM_NDK_VERSION:-}

usage() {
  cat <<'EOF'
Usage:
  scripts/sbom.sh [--out DIR] [--ndk-version VERSION]
Env:
  SBOM_OUT / PYTHON / GRADLE_CMD / GRADLE_OFFLINE=1 / SBOM_NDK_VERSION
Output:
  sbom/mclash-android-<version>.cdx.json (+ .sha256, validation.txt)
  sbom/raw/{cargo-metadata.json,gradle-deps-releaseRuntimeClasspath.txt,boringssl/}
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0;;
    --out) [ $# -ge 2 ] || { echo "missing --out" >&2; exit 2; }; OUT_DIR=$2; shift 2;;
    --ndk-version) [ $# -ge 2 ] || { echo "missing --ndk-version" >&2; exit 2; }; NDK_VERSION=$2; shift 2;;
    *) echo "unknown arg $1" >&2; usage >&2; exit 2;;
  esac
done

ROOT_ABS="$(cd "$ROOT_DIR" && abs_pwd)"
OUT_ABS="$(mkdir -p "$OUT_DIR" && cd "$OUT_DIR" && abs_pwd)"
RAW="$OUT_ABS/raw"
SCHEMA_DIR="$ROOT_ABS/scripts/sbom/schema"
mkdir -p "$RAW/boringssl"

fail() { echo "sbom: FAIL: $*" >&2; exit 3; }
command -v "$PYTHON" >/dev/null 2>&1 || fail "python not found: $PYTHON"
command -v cargo >/dev/null 2>&1 || fail "cargo not found"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum not found"
[ -f "$SCHEMA_DIR/bom-1.5.schema.json" ] || fail "vendored schema missing: $SCHEMA_DIR/bom-1.5.schema.json"
[ -f "$SCHEMA_DIR/spdx.schema.json" ] || fail "vendored schema missing: $SCHEMA_DIR/spdx.schema.json"
[ -f "$SCHEMA_DIR/jsf-0.82.schema.json" ] || fail "vendored schema missing: $SCHEMA_DIR/jsf-0.82.schema.json"

if [ -z "$GRADLE_CMD" ]; then
  if [ -x "$ROOT_ABS/gradlew" ]; then GRADLE_CMD="$ROOT_ABS/gradlew"; else GRADLE_CMD=gradle; fi
fi
command -v "$GRADLE_CMD" >/dev/null 2>&1 || fail "gradle not found (set GRADLE_CMD)"
GRADLE_ARGS=(-q :app:dependencies --configuration releaseRuntimeClasspath --no-configuration-cache --console=plain)
if [ "${GRADLE_OFFLINE:-0}" = "1" ]; then GRADLE_ARGS+=(--offline); fi

echo "== cargo metadata (--locked) =="
(cd "$ROOT_ABS/rust" && cargo metadata --format-version 1 --locked) > "$RAW/cargo-metadata.json"
[ -s "$RAW/cargo-metadata.json" ] || fail "cargo metadata empty"

echo "== gradle releaseRuntimeClasspath =="
"$GRADLE_CMD" "${GRADLE_ARGS[@]}" > "$RAW/gradle-deps-releaseRuntimeClasspath.txt" || fail "gradle dependencies failed"
grep -q -- '--- ' "$RAW/gradle-deps-releaseRuntimeClasspath.txt" || fail "gradle deps output has no components"

GRADLE_VERSION="$("$GRADLE_CMD" --version 2>/dev/null | awk '/^Gradle /{print $2; exit}' || true)"
[ -n "$GRADLE_VERSION" ] || GRADLE_VERSION="unknown"

if [ -z "$NDK_VERSION" ] && [ -n "${ANDROID_NDK_HOME:-}" ] && [ -f "$ANDROID_NDK_HOME/source.properties" ]; then
  NDK_VERSION="$(sed -n 's/^Pkg.Revision[[:space:]]*=[[:space:]]*//p' "$ANDROID_NDK_HOME/source.properties" | head -1)"
fi
NDK_VERSION="${NDK_VERSION:-30.0.16248370}"

echo "== BoringSSL stamps (raw copy) =="
for abi in arm64-v8a x86_64; do
  stamp="$ROOT_ABS/third_party/boringssl/android-$abi/lib/bssl-stamp.txt"
  [ -f "$stamp" ] || fail "BoringSSL stamp missing: third_party/boringssl/android-$abi/lib/bssl-stamp.txt"
  mkdir -p "$RAW/boringssl/$abi"
  cp "$stamp" "$RAW/boringssl/$abi/bssl-stamp.txt"
done

export SBOM_ROOT="$ROOT_ABS"
export SBOM_OUT="$OUT_ABS"
export SBOM_RAW="$RAW"
export SBOM_SCHEMA="$SCHEMA_DIR"
export SBOM_NDK_VERSION="$NDK_VERSION"
export SBOM_GRADLE_VERSION="$GRADLE_VERSION"

echo "== generate + validate CycloneDX 1.5 =="
"$PYTHON" - <<'PY'
import hashlib
import importlib.metadata
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone

root = os.environ['SBOM_ROOT']
out = os.environ['SBOM_OUT']
raw = os.environ['SBOM_RAW']
schema_dir = os.environ['SBOM_SCHEMA']
ndk_version = os.environ['SBOM_NDK_VERSION']
gradle_version = os.environ['SBOM_GRADLE_VERSION']

def fail(message, code=4):
    print('sbom: FAIL: ' + message, file=sys.stderr)
    raise SystemExit(code)

def read_text(path):
    with open(path, encoding='utf-8') as handle:
        return handle.read()

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()

def read_kv(path):
    data = {}
    for line in read_text(path).splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, value = line.split('=', 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        data[key.strip()] = value
    return data

app_kts = read_text(os.path.join(root, 'app', 'build.gradle.kts'))
version_match = re.search(r'^val fallbackVersionName = "([^"]+)"', app_kts, re.M)
code_match = re.search(r'^val fallbackVersionCode = ([0-9]+)', app_kts, re.M)
if not version_match or not code_match:
    fail('cannot read fallbackVersionName/fallbackVersionCode from app/build.gradle.kts')
app_version = version_match.group(1)
version_code = int(code_match.group(1))

bssl = read_kv(os.path.join(root, 'scripts', 'boringssl-source.pin'))
bssl_commit = bssl.get('bssl_commit', '')
bssl_chromium = bssl.get('chromium_version', '')
bssl_tag = bssl.get('chromium_tag', '')
bssl_api = bssl.get('api', '')
if not (bssl_commit and bssl_chromium and bssl_api):
    fail('BoringSSL source pin incomplete: scripts/boringssl-source.pin')

cargo = json.loads(read_text(os.path.join(raw, 'cargo-metadata.json')))
workspace_members = set(cargo.get('workspace_members') or [])
components = []
refs = set()

def add_component(comp):
    ref = comp.get('bom-ref') or (comp['name'] + '@' + comp.get('version', ''))
    comp['bom-ref'] = ref
    if ref in refs:
        return
    refs.add(ref)
    components.append(comp)

for pkg in cargo.get('packages') or []:
    name = pkg.get('name') or ''
    version = pkg.get('version') or ''
    if not name or not version:
        continue
    source = pkg.get('source') or ''
    comp = {'type': 'library', 'name': name, 'version': version}
    if 'registry+' in source:
        comp['purl'] = 'pkg:cargo/%s@%s' % (name, version)
    else:
        comp['properties'] = [
            {'name': 'mclash:source', 'value': 'path'},
            {'name': 'mclash:workspace_member', 'value': 'true' if pkg.get('id') in workspace_members else 'false'},
        ]
    license_text = pkg.get('license') or ''
    if re.fullmatch(r'[A-Za-z0-9.+-]+( (AND|OR) [A-Za-z0-9.+-]+)*', license_text):
        comp['licenses'] = [{'expression': license_text}]
    checksum = pkg.get('checksum') or ''
    if checksum and re.fullmatch(r'[0-9a-f]{64}', checksum):
        comp['hashes'] = [{'alg': 'SHA-256', 'content': checksum}]
    repository = pkg.get('repository') or ''
    if repository.startswith('https://'):
        comp['externalReferences'] = [{'type': 'vcs', 'url': repository}]
    add_component(comp)

gradle_seen = set()
for line in read_text(os.path.join(raw, 'gradle-deps-releaseRuntimeClasspath.txt')).splitlines():
    marker = '--- '
    index = line.find(marker)
    if index < 0:
        continue
    spec = line[index + len(marker):].strip()
    spec = spec.split(' (')[0].strip()
    if ' -> ' in spec:
        spec = spec.split(' -> ', 1)[1].split()[0]
    parts = spec.split(':')
    if len(parts) != 3:
        continue
    group, artifact, gversion = parts
    if not group or not artifact or not gversion or gversion in ('unspecified',):
        continue
    if not all(re.fullmatch(r'[A-Za-z0-9_.+-]+', part) for part in parts):
        continue
    purl = 'pkg:maven/%s/%s@%s' % (group, artifact, gversion)
    if purl in gradle_seen:
        continue
    gradle_seen.add(purl)
    add_component({
        'type': 'library',
        'group': group,
        'name': artifact,
        'version': gversion,
        'purl': purl,
    })

# 一等公民：NDK / BoringSSL（shipped ABIs）/ CMFA。
add_component({
    'type': 'framework',
    'name': 'Android NDK',
    'version': ndk_version,
    'purl': 'pkg:generic/android-ndk@' + ndk_version,
    'properties': [{'name': 'mclash:lts', 'value': 'r30'}],
})

for abi in ('arm64-v8a', 'x86_64'):
    stamp = read_kv(os.path.join(raw, 'boringssl', abi, 'bssl-stamp.txt'))
    if stamp.get('api') != bssl_api:
        fail('BoringSSL %s api=%r != pin api=%r' % (abi, stamp.get('api'), bssl_api))
    for key in ('lib_sha256', 'crypto_sha256'):
        if not re.fullmatch(r'[0-9a-f]{64}', stamp.get(key) or ''):
            fail('BoringSSL %s stamp missing/invalid %s' % (abi, key))
    add_component({
        'type': 'library',
        'group': 'google',
        'name': 'BoringSSL (' + abi + ')',
        'version': bssl_commit[:12],
        'purl': 'pkg:generic/boringssl@' + bssl_commit[:12] + '?arch=' + abi,
        'properties': [
            {'name': 'mclash:bssl:api', 'value': bssl_api},
            {'name': 'mclash:bssl:source_commit', 'value': bssl_commit},
            {'name': 'mclash:bssl:chromium', 'value': bssl_chromium},
            {'name': 'mclash:bssl:chromium_tag', 'value': bssl_tag},
            {'name': 'mclash:bssl:artifact_stamp_revision', 'value': stamp.get('revision', '')},
            {'name': 'mclash:bssl:lib_sha256', 'value': stamp['lib_sha256']},
            {'name': 'mclash:bssl:crypto_sha256', 'value': stamp['crypto_sha256']},
        ],
    })

add_component({
    'type': 'application',
    'name': 'Clash Meta for Android (CMFA)',
    'version': 'v2.11.37',
    'purl': 'pkg:github/MetaCubeX/ClashMetaForAndroid@v2.11.37',
    'properties': [
        {'name': 'mclash:commit', 'value': 'f454fa8'},
        {'name': 'mclash:role', 'value': 'upstream compatibility baseline'},
    ],
})

def tool_component(name, version, vendor=''):
    comp = {'type': 'application', 'name': name, 'version': version or 'unknown'}
    if vendor:
        comp['publisher'] = vendor
    return comp

def command_version(command, pattern):
    import subprocess
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=20)
    except Exception:
        return ''
    text = proc.stdout or ''
    text += '\n' + (proc.stderr or '')
    match = re.search(pattern, text)
    return match.group(1) if match else ''

rustc_version = command_version(['rustc', '--version'], r'rustc ([0-9][^\s]*)')
cargo_version = command_version(['cargo', '--version'], r'cargo ([0-9][^\s]*)')
java_version = command_version(['java', '-version'], r'version "([^"]+)"')
cmake_version = command_version(['cmake', '--version'], r'cmake version ([^\s]+)')
libs = read_text(os.path.join(root, 'gradle', 'libs.versions.toml'))
agp_match = re.search(r'^agp = "([^"]+)"', libs, re.M)
agp_version = agp_match.group(1) if agp_match else ''

tools = [
    tool_component('rustc', rustc_version, 'Rust Project'),
    tool_component('cargo', cargo_version, 'Rust Project'),
    tool_component('Gradle', gradle_version, 'Gradle'),
    tool_component('Android Gradle Plugin', agp_version, 'Google'),
    tool_component('OpenJDK', java_version, 'Eclipse Temurin/Microsoft'),
]
if cmake_version:
    tools.append(tool_component('CMake', cmake_version, 'Kitware'))

timestamp = os.environ.get('SOURCE_DATE_EPOCH')
if timestamp:
    stamp = datetime.fromtimestamp(int(timestamp), tz=timezone.utc)
else:
    stamp = datetime.now(timezone.utc)
timestamp_text = stamp.replace(microsecond=0).isoformat().replace('+00:00', 'Z')

root_ref = 'pkg:generic/cn.mcloud.mclash@' + app_version
root_component = {
    'type': 'application',
    'bom-ref': root_ref,
    'name': 'MClash Android',
    'version': app_version,
    'purl': root_ref,
    'properties': [
        {'name': 'mclash:applicationId', 'value': 'cn.mcloud.mclash'},
        {'name': 'mclash:versionCode', 'value': str(version_code)},
        {'name': 'mclash:abis', 'value': 'arm64-v8a,x86_64'},
    ],
}

bom = {
    'bomFormat': 'CycloneDX',
    'specVersion': '1.5',
    'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
    'version': 1,
    'metadata': {
        'timestamp': timestamp_text,
        'tools': {'components': tools},
        'component': root_component,
    },
    'components': sorted(components, key=lambda c: (c.get('purl', ''), c['name'], c.get('version', ''))),
    'dependencies': [{'ref': root_ref, 'dependsOn': sorted(refs)}],
}

body = json.dumps(bom, indent=2, ensure_ascii=False) + '\n'
name = 'mclash-android-%s.cdx.json' % app_version
path = os.path.join(out, name)
with open(path, 'w', encoding='utf-8', newline='\n') as handle:
    handle.write(body)

# 绝对路径 fail-closed：公开 SBOM 不得含本机路径。
bs = chr(92)
abs_patterns = ['"/opt/', '"/home/', '"/tmp/', '"/root/', '"/Users/', '"/private/']
for marker in abs_patterns:
    if marker in body:
        fail('absolute path marker in SBOM: ' + marker)
if re.search(r'(^|[^A-Za-z0-9])[A-Za-z]:[' + re.escape(bs) + '/]', body):
    fail('windows absolute drive path in SBOM')
if 'manifest_path' in body or 'workspace_root' in body:
    fail('cargo absolute path field leaked into SBOM')

# vendored schema 校验（jsonschema 固定版本；缺失 fail-closed）。
try:
    import jsonschema
    from jsonschema import Draft7Validator, RefResolver
except Exception as error:
    fail('jsonschema unavailable (install jsonschema==4.23.0 on the controlled machine): ' + str(error), 3)
try:
    jsonschema_version = importlib.metadata.version('jsonschema')
except Exception:
    jsonschema_version = getattr(jsonschema, '__version__', 'unknown')
schema_path = os.path.join(schema_dir, 'bom-1.5.schema.json')
schema = json.loads(read_text(schema_path))
schema['$id'] = 'file:///' + schema_path.replace(bs, '/')
import warnings
with warnings.catch_warnings():
    warnings.simplefilter('ignore')
    resolver = RefResolver(base_uri=schema['$id'], referrer=schema)
    validator = Draft7Validator(schema, resolver=resolver)
    errors = sorted(validator.iter_errors(bom), key=lambda e: list(e.path))
if errors:
    for error in errors[:5]:
        fail('schema: %s at %s' % (error.message, '/'.join(str(p) for p in error.path)))
    fail('schema: %d error(s)' % len(errors))

# 结构断言：关键组件/工具存在。
names = {c['name'] for c in components}
for required in ('Android NDK', 'BoringSSL (arm64-v8a)', 'BoringSSL (x86_64)',
                 'Clash Meta for Android (CMFA)'):
    if required not in names:
        fail('required component missing: ' + required)
if not any(c.get('purl', '').startswith('pkg:cargo/') for c in components):
    fail('no cargo components')
if not any(c.get('purl', '').startswith('pkg:maven/') for c in components):
    fail('no maven components')
if len(tools) < 4:
    fail('tool components incomplete')

sbom_sha = hashlib.sha256(body.encode('utf-8')).hexdigest()
with open(path + '.sha256', 'w', encoding='utf-8', newline='\n') as handle:
    handle.write(sbom_sha + '  ' + name + '\n')
schema_sha = sha256_file(schema_path)
validation = '\n'.join([
    'sbom: OK',
    'file=' + name,
    'sha256=' + sbom_sha,
    'format=CycloneDX-1.5',
    'schema=bom-1.5.schema.json sha256=' + schema_sha,
    'validator=jsonschema ' + jsonschema_version,
    'components=%d rust=%d maven=%d first_class=%d' % (
        len(components),
        sum(1 for c in components if c.get('purl', '').startswith('pkg:cargo/')),
        sum(1 for c in components if c.get('purl', '').startswith('pkg:maven/')),
        sum(1 for c in components if c.get('purl', '').startswith('pkg:generic/') or c.get('purl', '').startswith('pkg:github/')),
    ),
    'tools=' + ','.join(t['name'] + '@' + t['version'] for t in tools),
    'abs_paths=0',
    'required_components=ok',
    '',
])
with open(os.path.join(out, 'validation.txt'), 'w', encoding='utf-8', newline='\n') as handle:
    handle.write(validation)
print(validation)
PY

echo "== outputs =="
ls -l "$OUT_ABS"/*.cdx.json "$OUT_ABS"/*.cdx.json.sha256 "$OUT_ABS/validation.txt"
ls -l "$RAW"
