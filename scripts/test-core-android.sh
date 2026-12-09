#!/usr/bin/env bash
# TEST-ONLY: push client-core + a local profile to an Android device and verify SOCKS egress.
# Never commit real profiles/secrets. The remote test dir is removed unless KEEP=1.
set -euo pipefail
export MSYS_NO_PATHCONV=1

DEVICE=${1:?device serial, e.g. 127.0.0.1:16416}
BIN=${2:?path to android client-core binary}
PROFILE=${3:?path to local profile.json}
REMOTE=/data/local/tmp/mclash-test

adb -s "$DEVICE" shell "rm -rf $REMOTE && mkdir -p $REMOTE/logs"
adb -s "$DEVICE" push "$BIN" "$REMOTE/client-core" >/dev/null
adb -s "$DEVICE" push "$PROFILE" "$REMOTE/profile.json" >/dev/null
adb -s "$DEVICE" shell "chmod 755 $REMOTE/client-core"

GEO_ARGS=""
if [ -n "${GEOIP:-}" ] && [ -f "${GEOIP}" ]; then
    adb -s "$DEVICE" push "${GEOIP}" "$REMOTE/geoip.txt" >/dev/null
    GEO_ARGS="$GEO_ARGS --geoip $REMOTE/geoip.txt"
fi
if [ -n "${GEOSITE:-}" ] && [ -f "${GEOSITE}" ]; then
    adb -s "$DEVICE" push "${GEOSITE}" "$REMOTE/geosite.txt" >/dev/null
    GEO_ARGS="$GEO_ARGS --geosite $REMOTE/geosite.txt"
fi

adb -s "$DEVICE" shell "pkill -f '$REMOTE/client-core' 2>/dev/null || true"
adb -s "$DEVICE" shell "cd $REMOTE && nohup ./client-core --listen 127.0.0.1:1080 --profile profile.json --log-dir logs $GEO_ARGS >run.log 2>&1 &"
sleep 3

adb -s "$DEVICE" forward tcp:18080 tcp:1080 >/dev/null
CODE=$(curl --max-time 20 --socks5-hostname 127.0.0.1:18080 -sS -o /dev/null -w '%{http_code}' https://www.gstatic.com/generate_204 || true)
echo "socks_http_code=$CODE"

adb -s "$DEVICE" shell "grep -aiE 'error|panic|warn' $REMOTE/run.log | tail -20" 2>/dev/null || true

if [ "${KEEP:-0}" != "1" ]; then
    adb -s "$DEVICE" shell "pkill -f '$REMOTE/client-core' 2>/dev/null || true; rm -rf $REMOTE"
    adb -s "$DEVICE" forward --remove tcp:18080 >/dev/null 2>&1 || true
fi
