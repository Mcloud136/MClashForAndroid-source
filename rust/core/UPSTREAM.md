# client-core vendor 记录

- **来源**：`Mcloud136/MClash` → `crates/client-core`、`crates/tls-boring`、`crates/tls-boring-sys`。
- **Vendor pin（唯一事实源）**：`92509db961c2394133632297ce35fab931fe0f10`（`92509db`，
  `perf(tun): use poll/eventfd for Android rx`）。
  - 基础 pin `14d75839aeba411687454dd7d9496de6dcfe1616`（`14d7583`）是其祖先；
  - TLS 同步源 `8a492df9ce0fd18a7cf56bffc3008f5e20944344`（`8a492df`）是其祖先。
- **机器可读 pin**：`rust/core/UPSTREAM.pin`（schema 1；65 个 vendored 文件 + 4 个白名单；
  每个文件含 `sha256`（本地）与 `upstream_sha256`（92509db））。
- **校验**：`scripts/check-upstream-pin.sh`（CI gate 必跑）；如持有 92509db checkout/archive，
  追加 `--upstream <DIR>` 做真实全树 diff（DIR 为 git 仓库时还校验 HEAD=pin commit）。
- **复制日期**：2026-12-03；TLS 同步 2026-12-04；pin 更新 2026-12-08。
- **复制范围**：`crates/client-core` 的 `Cargo.toml`、`src/`；`tls-boring`、`tls-boring-sys`
  整树（均不含 `target/`）。上游 `crates/client-core/examples/*`（12 个）不 vendored，
  已列入 pin 的 `upstream_not_vendored`。
- **本地新增（非上游）**：本文件与 `UPSTREAM.pin` 仅存在于 Android 仓库，pin 中列为
  `excluded_local`。

## 白名单（4 文件；其余 61 文件与 92509db 逐字节相同）

| 文件 | 本地 SHA-256 | 92509db SHA-256 | 理由 |
| --- | --- | --- | --- |
| `rust/core/src/context.rs` | `de8c640e8319ec519c69d61226ab4b3481da230508adf1aafcb508cd969fcf18` | `5b66cbe788b7abbe218c5a90947b10dbaf9d83dd2d58b76a96ea9250ef5fc504` | Android 专属 `clear_current_context()`：JNI 在 core 启动/退出/`stop_core` 时清空快照；上游仅 Windows 构建路径。 |
| `rust/core/src/outbound.rs` | `d86cf1f6460412d3cd2a6c0f0d87ede8c745f2dd676d21776299e9c13f126d53` | `647e8cee9780cea901159ea2e99998d7ac4e59335ca1c1572a15c3e441020b14` | 非 Windows `ServerVerifier` 显式强转使 Android 编译通过；XHTTP `first_byte` 由 `VlessResponseGate`/`GateMetrics` 落账（TTFB 观测）。 |
| `rust/core/src/tun/mod.rs` | `a0de909bb9b33934962978fd10ee1fc18505dc09ae53a9a6e7ddb219ff34b94b` | `67bfce06dc5d3bddd731cff1df8afd7c32d96cdce4b1085fe3e423fea06e8c8f` | 保存 rx poll/eventfd 唤醒句柄、`reset_network()` 清 UDP 会话、Drop 兜底；`92509db` 已含 `tun/device_fd.rs` 本体，`mod.rs` 仅保留本地衔接差异。 |
| `rust/tls-boring-sys/build.rs` | `ad179b9eb6433ab15708a51bec196cef11442220ee612863a1c06727a1241e62` | `9117a19936616861edc6fd7fbd293ee947e9402bb0d0fbf73a5ddddc6bf318c6` | BoringSSL Android x86_64 目标映射（预编译库路径）；上游仅 Windows/Linux 构建。 |

- 不允许“未列入白名单的差异”：`check-upstream-pin.sh` 对全部 65 个文件做 hash 校验，
  非白名单文件必须与 `upstream_sha256` 相同；新增未 pin 文件/缺失文件/白名单漂移均 fail。
- 更新 pin 的正确流程：上游修复先回流 MClash → 在 MClash 取新 commit → 重新生成
  `UPSTREAM.pin`（全树 hash + 白名单）→ 更新本表与理由 → 跑本地与 `--upstream` 校验。

## 同步与依赖

- `client-panel` 仍为本仓库 vendored 副本（`rust/client-panel`），依赖路径 `../client-panel`。
- 上游修复先回流 MClash 主仓，再按 pin 快照重放；Android 专属改动集中在 TUN/context/JNI
  与构建脚本，共享 TLS 协议代码保持同源。
- 本地 `device_fd.rs` 已与 92509db 一致（poll/eventfd 提交），不再属于白名单。

## BoringSSL 产物

`third_party/boringssl/android-arm64-v8a`（api=44，lib_sha256 `e30e5f08…` / crypto
`5d96434d…`）、`android-x86_64`（`a6a05f63…` / `17ec1b44…`）；`armeabi-v7a` 仅保留
可构建性验证，v1.0 不 ship。产物不入 git，由 `scripts/build-boringssl-android.sh` 在
受控构建机生成；源 tag/commit pin 见 W5a 设计文档与构建记录。

## 许可

client-core MIT、tls-boring* MIT、BoringSSL Apache-2.0；整体 APK 仍为 GPL-3.0。
