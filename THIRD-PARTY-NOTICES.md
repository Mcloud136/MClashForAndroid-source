# Third-Party Notices

本文件记录 Mclash for Android 使用的第三方组件、数据与许可证。当前为 0.0.1-beta 实现阶段；完整清单将在 M5 发布门禁时由 SBOM 工具生成并补齐许可证原文。

## 已确认的上游

| 组件 | 来源 | 许可证 | 用途 | 状态 |
|---|---|---|---|---|
| ClashMetaForAndroid (CMFA) | https://github.com/MetaCubeX/ClashMetaForAndroid | GPL-3.0 | UI/设计组件/系统集成参考，派生基线 v2.11.37 `f454fa8` | 派生（GPL-3.0） |
| MClash client-core / client-panel | MClash 桌面端 | MIT | Rust 代理内核与面板客户端 | 移植（保留 MIT 版权头） |
| AndroidX / Material Components | Google | Apache-2.0 | Android UI 与系统组件 | 计划使用 |
| Kotlin / Kotlin Coroutines | JetBrains | Apache-2.0 | Android 系统层与 UI | 计划使用 |
| Rust crates（tokio、rustls、ring/aws-lc-rs、smoltcp 等） | crates.io | MIT / Apache-2.0 等 | Rust 内核依赖 | 使用中，M5 SBOM 复核 |
| BoringSSL（AOSP/Chromium M158.0.8127.30，API 44） | Chromium `third_party/boringssl` | Apache-2.0 | 代理出站 TLS ClientHello 与 Chromium 对齐 | 静态链接（android-arm64-v8a / x86_64） |
| brotli-decompressor | https://github.com/dropbox/rust-brotli-decompressor | BSD-3-Clause OR MIT | 压缩证书解压（compress_certificate） | 使用中 |
| Chromium libc++ / Android NDK libc++ | Chromium、Android NDK r30 | Apache-2.0 WITH LLVM-exception | BoringSSL C++ 运行时（`libc++_static.a` / `libc++abi.a`） | 静态链接 |
| geo 数据（如引入） | MetaCubeX meta-rules-dat 等 | 以数据源声明为准 | 规则/GeoIP 数据 | M0 决策，单独署名 |

## M0/M5 补齐要求

- Android：Gradle 依赖树、SBOM（CycloneDX 或 SPDX）、所有 `.aar`/`.jar` 及预编译 `.so` 的许可证。
- Rust：`cargo deny`/`cargo metadata` 生成依赖清单，核对 `LICENSE` 与 copyleft 兼容性。
- 数据：geo/规则数据来源、许可证、再分发条款。
- 更新清单签名公钥、证书指纹与发布材料不在此文件范围。

## 注意

- CMFA 的 GPL-3.0 适用于派生代码；Rust Core 的 MIT 许可不等于整个 APK 的许可结论。
- 本项目不使用 mihomo、Clash.Meta、Go 内核、遥测或广告 SDK。
