# scripts

本目录预留给构建与同步脚本，设计阶段暂不包含实现。计划中的脚本：

| 脚本 | 用途 | 引入阶段 |
|---|---|---|
| `sync-core.ps1` / `sync-core.sh` | 从 MClash 仓库按 pin commit 同步 Rust `client-core` / `client-panel` 到 `core/` | M0/M1 |
| `build-core.ps1` | cargo-ndk 交叉编译 Rust Core（arm64-v8a / armeabi-v7a / x86_64） | M2a |
| `build-apk.ps1` | Gradle 组装 APK/AAB、签名与 16KB 校验 | M2b/M5 |
| `verify-release.ps1` | SHA-256、签名清单、ABI、证书指纹、GPL 源码包一致性检查 | M5 |

约束：

- 脚本不得硬编码密钥、Token、订阅 URL 或本机临时路径。
- 构建基线版本在 M0 锁定并记录于 `项目里程碑文档`。
- 签名材料仅通过 CI secrets 注入，不进入仓库。
