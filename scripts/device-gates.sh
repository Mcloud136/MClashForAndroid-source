#!/usr/bin/env bash
# 真机门禁自动化骨架（debug 流程 + 可选切换/长稳/启停轮次）。凭据只在设备端读取，不落日志。
# 用法: scripts/device-gates.sh <serial> <cred-file> [--cycles N] [--soak N] [--switch]
#       scripts/device-gates.sh --dry-run [--cycles N] [--soak N] [--switch]
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  device-gates.sh <serial> <cred-file> [options]
  device-gates.sh --dry-run [options]
  device-gates.sh --help

Options:
  --cycles N   N 轮 stopVpn -> startVpn -> probe；记录 stop/start 耗时、fd、
               threads、RSS 与失败原因；同时断言 tun0 与 vpn_desired。N 为正整数。
  --soak N     legacy probe + 资源采样；不参与 M6.0 fail-closed cycles 门禁。
  --switch     legacy Wi-Fi off -> on 切换探针；不参与 cycles 门禁。
  --dry-run    只打印计划，不访问 adb、不读取 cred-file、不安装。
  -h, --help   显示本帮助。

Env:
  ADB                 adb 可执行文件（默认 adb）
  PROBE_TIMEOUT_S     probe 等待秒数（默认 35）
  STOP_TIMEOUT_MS     stopVpn 等待毫秒（默认 20000）
  START_TIMEOUT_MS    startVpn 等待毫秒（默认 20000）
  KEEP_CRED=1         保留设备端 /data/local/tmp/cred.txt（默认测后删除）

说明:
  cycles 使用 debug receiver 的 stop_vpn/start_vpn/status，等待真实状态后 probe
  https://www.gstatic.com/generate_204。adbd 不可用/状态超时/非 200|204 均
  非零退出，不伪造通过。
EOF
}

SERIAL=""
CRED=""
CYCLES=0
SOAK=0
SWITCH=0
DRY_RUN=0
PROBE_TIMEOUT_S=${PROBE_TIMEOUT_S:-35}
STOP_TIMEOUT_MS=${STOP_TIMEOUT_MS:-20000}
START_TIMEOUT_MS=${START_TIMEOUT_MS:-20000}

while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --cycles)
      [ $# -ge 2 ] || { echo "missing value for --cycles" >&2; exit 2; }
      [[ "$2" =~ ^[1-9][0-9]*$ ]] || { echo "--cycles must be a positive integer" >&2; exit 2; }
      CYCLES=$2
      shift 2
      ;;
    --soak)
      [ $# -ge 2 ] || { echo "missing value for --soak" >&2; exit 2; }
      [[ "$2" =~ ^[1-9][0-9]*$ ]] || { echo "--soak must be a positive integer" >&2; exit 2; }
      SOAK=$2
      shift 2
      ;;
    --switch)
      SWITCH=1
      shift
      ;;
    --*)
      echo "unknown arg $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -z "$SERIAL" ]; then
        SERIAL=$1
      elif [ -z "$CRED" ]; then
        CRED=$1
      else
        echo "unexpected positional arg $1" >&2
        exit 2
      fi
      shift
      ;;
  esac
done

if [ "$DRY_RUN" = 1 ]; then
  SERIAL=${SERIAL:-DRY-SERIAL}
  CRED=${CRED:-DRY-CRED-FILE}
else
  [ -n "$SERIAL" ] || { usage >&2; exit 2; }
  [ -n "$CRED" ] || { usage >&2; exit 2; }
fi

ADB=${ADB:-adb}
A=("$ADB" -s "$SERIAL")
APK=app/build/outputs/apk/debug/app-debug.apk
PROBE=probe/build/outputs/apk/debug/probe-debug.apk
PKG=cn.mcloud.mclash
PROBE_PKG=cn.mcloud.mclash.probe

now_ms() {
  date +%s%3N
}

RUN_ID="m6-$(date +%s)-$$"

dry_run_plan() {
  echo "dry-run: adb=$ADB serial=$SERIAL cred=$CRED"
  echo "dry-run: install $APK"
  echo "dry-run: install $PROBE"
  if [ "$SWITCH" = 1 ]; then
    echo "dry-run: legacy switch probe: Wi-Fi off -> on (not cycles gate)"
  fi
  if [ "$CYCLES" -gt 0 ]; then
    echo "dry-run: $CYCLES cycles: stop_vpn -> wait stopped -> start_vpn -> wait running -> probe"
    echo "dry-run: record stop_ms/start_ms/fd/threads/rss and failure reason"
  fi
  if [ "$SOAK" -gt 0 ]; then
    echo "dry-run: $SOAK legacy soak rounds: probe + fd/threads/rss (not cycles gate)"
  fi
  echo "dry-run: no adb access, no credential read, no install performed"
}

if [ "$DRY_RUN" = 1 ]; then
  dry_run_plan
  exit 0
fi

[ -f "$CRED" ] || { echo "cred file not found: $CRED" >&2; exit 2; }

DEVICE_READY=0
cleanup() {
  if [ "$DEVICE_READY" = 1 ] && [ "${KEEP_CRED:-0}" != 1 ]; then
    "${A[@]}" shell rm -f /data/local/tmp/cred.txt >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

require_device() {
  "${A[@]}" get-state >/dev/null 2>&1 || {
    echo "ERROR: adbd unavailable for serial=$SERIAL (adb get-state failed)" >&2
    exit 3
  }
}

reset_logcat() {
  local leftover
  if ! "${A[@]}" logcat -c >/dev/null 2>&1; then
    echo "ERROR: logcat -c failed; refusing to use stale logs" >&2
    return 3
  fi
  leftover=$("${A[@]}" logcat -d -s MCLASH_TEST:V 2>/dev/null || true)
  if printf '%s\n' "$leftover" | grep -Eq 'debug_status|probe_result'; then
    echo "ERROR: logcat -c did not clear MCLASH_TEST buffer" >&2
    return 3
  fi
  return 0
}

status_vpn() {
  local line state start_s
  reset_logcat || return 3
  start_s=$("${A[@]}" shell date +%s | tr -d '\r')
  [ -n "$start_s" ] || { echo "ERROR: cannot read device clock" >&2; return 3; }
  if ! "${A[@]}" shell am broadcast -n "$PKG/.DebugCmdReceiver" \
    -a "$PKG.DEBUG_CMD" --es op status >/dev/null; then
    echo "ERROR: status broadcast failed" >&2
    return 3
  fi
  for _ in $(seq 1 15); do
    line=$("${A[@]}" logcat -v epoch -d -s MCLASH_TEST:V 2>/dev/null \
      | awk -v start="$start_s" '$1 ~ /^[0-9]+(\.[0-9]+)?$/ && ($1 + 0) >= start' \
      | grep 'debug_status' | tail -1 || true)
    if [ -n "$line" ]; then
      state=$(printf '%s' "$line" | sed -n 's/.*vpn={[^}]*"state":"\([^"]*\)".*/\1/p')
      if [ -n "$state" ]; then
        echo "$state"
        return 0
      fi
    fi
    sleep 0.2
  done
  return 1
}

wait_vpn_state() {
  local expected=$1 timeout_ms=$2 deadline state rc
  deadline=$(( $(now_ms) + timeout_ms ))
  while [ "$(now_ms)" -lt "$deadline" ]; do
    if state=$(status_vpn 2>/dev/null); then
      [ "$state" = "$expected" ] && return 0
    else
      rc=$?
      [ "$rc" -eq 3 ] && return 3
    fi
    sleep 0.5
  done
  return 1
}

core_pid() {
  "${A[@]}" shell "ps -A -o PID,ARGS | grep 'cn.mcloud.mclash:core' | grep -v grep | awk '{print \$1}' | head -1" | tr -d '\r'
}

resource_sample() {
  local pid fds thr rss
  pid=$(core_pid)
  if [ -z "$pid" ]; then
    echo "fd=n/a thr=n/a rss_kb=n/a core_pid=n/a"
    return 0
  fi
  fds=$("${A[@]}" shell "ls /proc/$pid/fd 2>/dev/null | wc -l" | tr -d '\r')
  thr=$("${A[@]}" shell "grep Threads /proc/$pid/status | awk '{print \$2}'" | tr -d '\r')
  rss=$("${A[@]}" shell "grep VmRSS /proc/$pid/status | awk '{print \$2}'" | tr -d '\r')
  echo "fd=$fds thr=$thr rss_kb=$rss core_pid=$pid"
}

probe_fast() {
  local probe_id=$1 out status url
  reset_logcat || return 3
  url="https://www.gstatic.com/generate_204?m6=${probe_id}"
  "${A[@]}" shell am force-stop "$PROBE_PKG" >/dev/null 2>&1 || true
  if ! "${A[@]}" shell am start -n "$PROBE_PKG/.ProbeActivity" \
    --es url "$url" --es speed_bytes 0 >/dev/null 2>&1; then
    echo "ERROR: probe activity start failed" >&2
    return 1
  fi
  local deadline=$(( $(now_ms) + PROBE_TIMEOUT_S * 1000 ))
  while [ "$(now_ms)" -lt "$deadline" ]; do
    out=$("${A[@]}" logcat -d -s MCLASH_TEST:V 2>/dev/null \
      | grep -F "$probe_id" | grep 'probe_result i=0' | tail -1 || true)
    if [ -n "$out" ]; then
      echo "$out"
      status=$(printf '%s' "$out" | sed -n 's/.*status=\([0-9][0-9][0-9]\).*/\1/p')
      [ "$status" = 200 ] || [ "$status" = 204 ]
      return
    fi
    sleep 1
  done
  echo "probe_timeout"
  return 1
}

assert_vpn_stopped() {
  local rc out
  "${A[@]}" get-state >/dev/null 2>&1 || { echo "adbd_unavailable"; return 1; }

  out=$("${A[@]}" shell ip link show tun0 2>&1); rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "tun0_still_present"
    return 1
  fi
  if [ "$rc" -ne 1 ]; then
    echo "tun0_check_failed_rc=$rc"
    return 1
  fi
  if printf '%s\n' "$out" | grep -Eqi 'error:|permission denied|operation not permitted|not found'; then
    echo "tun0_check_error_output"
    return 1
  fi

  out=$("${A[@]}" shell run-as "$PKG" test -f files/vpn_desired 2>&1); rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "vpn_desired_still_present"
    return 1
  fi
  if [ "$rc" -ne 1 ]; then
    echo "vpn_desired_check_failed_rc=$rc"
    return 1
  fi
  if [ -n "$out" ]; then
    echo "vpn_desired_check_error_output"
    return 1
  fi
  return 0
}

assert_vpn_running() {
  if ! "${A[@]}" shell ip link show tun0 >/dev/null 2>&1; then
    echo "tun0_missing"
    return 1
  fi
  if ! "${A[@]}" shell run-as "$PKG" test -f files/vpn_desired >/dev/null 2>&1; then
    echo "vpn_desired_missing"
    return 1
  fi
  return 0
}

probe_legacy() {
  "${A[@]}" shell am force-stop "$PROBE_PKG"
  "${A[@]}" shell am start -n "$PROBE_PKG/.ProbeActivity" >/dev/null 2>&1
  sleep "${1:-35}"
  "${A[@]}" logcat -d -s MCLASH_TEST:V | grep -E 'probe_result|probe_speed ' | tail -2
}

run_cycles() {
  local rounds=$1 i t0 stop_ms start_ms resources out reason rc probe_id
  echo "== cycles rounds=$rounds =="
  for i in $(seq 1 "$rounds"); do
    t0=$(now_ms)
    "${A[@]}" shell am broadcast -n "$PKG/.DebugCmdReceiver" \
      -a "$PKG.DEBUG_CMD" --es op stop_vpn >/dev/null
    if wait_vpn_state stopped "$STOP_TIMEOUT_MS"; then rc=0; else rc=$?; fi
    if [ "$rc" -eq 3 ]; then
      echo "cycle=$i result=FAIL reason=log_reset_or_status_failure"
      return 3
    fi
    if [ "$rc" -ne 0 ]; then
      echo "cycle=$i result=FAIL reason=stop_timeout stop_ms=$(($(now_ms)-t0)) $(resource_sample)"
      return 1
    fi
    stop_ms=$(($(now_ms)-t0))
    if ! reason=$(assert_vpn_stopped); then
      echo "cycle=$i result=FAIL reason=stopped_$reason stop_ms=$stop_ms $(resource_sample)"
      return 1
    fi

    t0=$(now_ms)
    "${A[@]}" shell am broadcast -n "$PKG/.DebugCmdReceiver" \
      -a "$PKG.DEBUG_CMD" --es op start_vpn >/dev/null
    if wait_vpn_state running "$START_TIMEOUT_MS"; then rc=0; else rc=$?; fi
    if [ "$rc" -eq 3 ]; then
      echo "cycle=$i result=FAIL reason=log_reset_or_status_failure"
      return 3
    fi
    if [ "$rc" -ne 0 ]; then
      echo "cycle=$i result=FAIL reason=start_timeout start_ms=$(($(now_ms)-t0)) $(resource_sample)"
      return 1
    fi
    start_ms=$(($(now_ms)-t0))
    if ! reason=$(assert_vpn_running); then
      echo "cycle=$i result=FAIL reason=running_$reason start_ms=$start_ms $(resource_sample)"
      return 1
    fi

    probe_id="m6-${RUN_ID}-${i}"
    if out=$(probe_fast "$probe_id"); then rc=0; else rc=$?; fi
    if [ "$rc" -eq 3 ]; then
      echo "cycle=$i result=FAIL reason=log_reset_failure"
      return 3
    fi
    if [ "$rc" -ne 0 ]; then
      echo "cycle=$i result=FAIL reason=probe_failed stop_ms=$stop_ms start_ms=$start_ms $(resource_sample) probe=$out"
      return 1
    fi
    resources=$(resource_sample)
    probe_status=$(printf '%s' "$out" | sed -n 's/.*status=\([0-9][0-9][0-9]\).*/\1/p')
    echo "cycle=$i result=OK stop_ms=$stop_ms start_ms=$start_ms $resources probe_status=${probe_status:-unknown}"
  done
  return 0
}

require_device
echo "== device =="
"${A[@]}" shell getprop ro.product.model
"${A[@]}" shell getprop ro.build.version.release
"${A[@]}" shell getprop ro.build.version.sdk
DEVICE_READY=1

echo "== install =="
"${A[@]}" install -r "$APK" | tail -1
"${A[@]}" install -r "$PROBE" | tail -1
"${A[@]}" shell appops set "$PKG" ACTIVATE_VPN allow || true
"${A[@]}" push "$CRED" /data/local/tmp/cred.txt >/dev/null
"${A[@]}" shell 'E=$(sed -n 1p /data/local/tmp/cred.txt); P=$(sed -n 2p /data/local/tmp/cred.txt); am force-stop cn.mcloud.mclash; am start -n cn.mcloud.mclash/.GateActivity --ez debug_accept_disclaimer true --es debug_email "$E" --es debug_password "$P" --ez debug_auto_login true --ez debug_remember true --ez debug_start_vpn true' >/dev/null
sleep 25
"${A[@]}" logcat -d -s MCLASH_TEST:V | grep -E 'login_ok|subscription_ok|profile_ok|vpn_start_ok|vpn_protect_first|vpn_underlying' | tail -8

if [ "$SWITCH" = 1 ]; then
  echo "== switch (legacy probe; not M6.0 cycles gate): wifi off -> cellular =="
  "${A[@]}" shell svc data enable || true
  "${A[@]}" shell svc wifi disable || true
  sleep 10
  "${A[@]}" logcat -d -s MCLASH_TEST:V | grep -E 'vpn_network_lost|vpn_underlying' | tail -3
  probe_legacy 40
  echo "== switch: wifi on =="
  "${A[@]}" shell svc wifi enable || true
  sleep 15
  "${A[@]}" logcat -d -s MCLASH_TEST:V | grep -E 'vpn_network_available|vpn_underlying' | tail -3
  probe_legacy 40
fi

if [ "$CYCLES" -gt 0 ]; then
  if run_cycles "$CYCLES"; then
    :
  else
    rc=$?
    if [ "$rc" -eq 3 ]; then
      exit 3
    fi
    exit 4
  fi
fi

if [ "$SOAK" -gt 0 ]; then
  CORE=$(core_pid)
  echo "== soak (legacy probe; not M6.0 cycles gate) rounds=$SOAK core=$CORE =="
  i=0
  while [ "$i" -lt "$SOAK" ]; do
    probe_legacy 35 >/dev/null
    fds=$("${A[@]}" shell "ls /proc/$CORE/fd | wc -l" | tr -d '\r')
    thr=$("${A[@]}" shell "grep Threads /proc/$CORE/status | awk '{print \$2}'" | tr -d '\r')
    rss=$("${A[@]}" shell "grep VmRSS /proc/$CORE/status | awk '{print \$2}'" | tr -d '\r')
    echo "round=$i fds=$fds thr=$thr rss_kb=$rss"
    i=$((i+1))
  done
fi
echo "done"
