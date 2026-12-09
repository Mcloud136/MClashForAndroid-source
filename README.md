# MClash for Android

MClash for Android 是 MClash 桌面客户端的 Android 版本：以 ClashMetaForAndroid（CMFA）的 UI 与设计组件为视觉基座，使用自研 Rust client-core 作为代理内核，对接 v2board 账户体系，实现“登录 → 自动订阅 → 选择节点 → 开启代理”的账户驱动单订阅体验。

## 许可证

- 本项目整体以 **GNU General Public License v3.0** 发布（见 [LICENSE](LICENSE)），因为 UI 层派生自 CMFA（GPL-3.0，v2.11.37 / `f454fa8`）。
- Rust client-core / client-panel 保留其上游 **MIT** 版权头。
- 第三方组件与数据来源见 [NOTICE](NOTICE) 与 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

## 构建

- 依赖：JDK 17+、Android SDK 37、NDK r30、Rust stable（`aarch64-linux-android` / `x86_64-linux-android`）、cargo-ndk 4.1.2、CMake、perl。
- BoringSSL：版本 pin 于 `scripts/boringssl-source.pin`；CI 从固定源构建（工作流 `build-boringssl`）。
- 面板中间件密钥：完整构建需要仓库外的 `rust/client-panel/sec-password.txt`（已 gitignore），或 CI 的 `PANEL_SECRET`（600 临时文件）；不含该密钥时无法编译完整 panel。
- 常用命令：`./gradlew :app:assembleDebug`、`cd rust && cargo ndk ... build --release -p mclash-update-verify`、`.github/workflows/android-release.yml`（`workflow_dispatch` 只 build/gate；`push tags v*` 完整签名/双源发布）。

## 发布与更新链

- 双源：Gitee 优先、GitHub 回退；清单 Ed25519 签名、证书 pin、fail-closed。
- 清单路径：`updater/android/latest.json`；Release 资产托管在 GitHub/Gitee。
- 本仓库仅包含 Android 客户端源码；服务端不在本仓库；测试证据/内部设计文档不在公开仓库中。
