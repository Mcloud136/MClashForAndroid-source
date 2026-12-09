use std::{
    env,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

/// 与 chromium-src-158（M158.0.8127.30）同源的 BoringSSL API 版本。
/// 构建脚本写入 `bssl-stamp.txt`，build.rs 校验；升级 Chromium 时同步修改。
const EXPECTED_BORINGSSL_API: u32 = 44;
/// 计划固定的 BoringSSL revision（chromium-src-158 README.chromium）。
const EXPECTED_BORINGSSL_REVISION: &str = "ea9f3a34c3977144c45d272be81842fd891a0bdb";

fn main() {
    println!("cargo:rerun-if-env-changed=MCLASH_BORINGSSL_LIB_DIR");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo = manifest
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace layout: crates/tls-boring-sys");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let override_dir = env::var_os("MCLASH_BORINGSSL_LIB_DIR").map(PathBuf::from);
    let strict_stamp = override_dir.is_none();
    let (mut lib_dir, libs) = match override_dir {
        Some(dir) => (dir, default_libs(&target_os)),
        None => {
            let (dir, libs) = platform_dir(repo, &target_os, &target_arch);
            (dir, libs)
        }
    };
    // Android/Linux 脚本按计划输出到 <平台目录>/lib/；Windows 产物在平台目录根部。
    // 目录存在不等于库存在（android-<abi>/ 只含 lib/ 子目录），按实际文件判断。
    let libs_present = |dir: &std::path::Path| {
        libs.iter()
            .all(|lib| library_path(dir, lib, &target_os).exists())
    };
    if !libs_present(&lib_dir) {
        let nested = lib_dir.join("lib");
        if libs_present(&nested) {
            lib_dir = nested;
        }
    }

    if !lib_dir.exists() {
        panic!(
            "BoringSSL libraries not found at {}. Run the platform build script first \
             (scripts/build-boringssl-win.sh / scripts/build-boringssl-android.sh), \
             or set MCLASH_BORINGSSL_LIB_DIR.",
            lib_dir.display()
        );
    }
    let missing: Vec<PathBuf> = libs
        .iter()
        .map(|lib| library_path(&lib_dir, lib, &target_os))
        .filter(|path| !path.exists())
        .collect();
    if !missing.is_empty() {
        panic!(
            "BoringSSL library files missing under {}: {}. Run the platform build script \
             (scripts/build-boringssl-win.sh / scripts/build-boringssl-android.sh) or fix \
             MCLASH_BORINGSSL_LIB_DIR.",
            lib_dir.display(),
            missing
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    check_stamp(&lib_dir, &libs, &target_os, strict_stamp);

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    for lib in &libs {
        println!("cargo:rustc-link-lib=static={lib}");
        let file = library_path(&lib_dir, lib, &target_os);
        println!("cargo:rerun-if-changed={}", file.display());
    }

    match target_os.as_str() {
        "windows" => {
            for lib in ["ws2_32", "advapi32", "userenv", "bcrypt", "ntdll"] {
                println!("cargo:rustc-link-lib={lib}");
            }
        }
        "android" => {
            println!("cargo:rustc-link-lib=dylib=log");
            // 优先使用 API 目录的 libc.so（带 LIBC_N 等版本定义），否则 armv7 的
            // compiler-rt 对 __aeabi_*@@LIBC_N 的引用会因选中静态 libc.a 而失败。
            println!("cargo:rerun-if-env-changed=_CARGO_NDK_LINK_TARGET");
            println!("cargo:rerun-if-env-changed=CARGO_NDK_LINK_TARGET");
            if let Some(dir) = android_api_lib_dir(&target_arch) {
                println!("cargo:rustc-link-search=native={}", dir.display());
            }
            // 若构建环境提供 NDK 路径，补上 libc++ 静态库搜索目录；脚本也会把
            // libc++_static/libc++abi 复制到平台 lib 目录作为首选来源。
            println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
            println!("cargo:rerun-if-env-changed=ANDROID_NDK_ROOT");
            if let Some(dir) = android_libcxx_dir(&target_arch) {
                println!("cargo:rustc-link-search=native={}", dir.display());
            }
            if let Some((dir, lib)) = android_builtins(&target_arch) {
                println!("cargo:rustc-link-search=native={}", dir.display());
                println!("cargo:rustc-link-lib=static={lib}");
            }
            // BoringSSL 的少量 C++ 文件依赖 NDK libc++；静态链接保持 APK 自包含。
            println!("cargo:rustc-link-lib=static=c++_static");
            println!("cargo:rustc-link-lib=static=c++abi");
        }
        _ => {}
    }
}

fn ndk_host() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows-x86_64"
    } else if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    }
}

fn android_triple(target_arch: &str) -> Option<&'static str> {
    match target_arch {
        "aarch64" => Some("aarch64-linux-android"),
        "arm" => Some("arm-linux-androideabi"),
        "x86_64" => Some("x86_64-linux-android"),
        "x86" => Some("i686-linux-android"),
        _ => None,
    }
}

fn android_api_lib_dir(target_arch: &str) -> Option<PathBuf> {
    let ndk = env::var_os("ANDROID_NDK_HOME").or_else(|| env::var_os("ANDROID_NDK_ROOT"))?;
    // cargo-ndk 4.1.2 导出 `_CARGO_NDK_LINK_TARGET`（前导下划线）；旧版本/自定义
    // 包装可能用不带下划线的名字，两者兼容。
    let target = env::var("_CARGO_NDK_LINK_TARGET")
        .or_else(|_| env::var("CARGO_NDK_LINK_TARGET"))
        .ok()?;
    let target = target.strip_prefix("--target=").unwrap_or(&target);
    // 例如 aarch64-linux-android24 / armv7a-linux-androideabi24
    let api: String = target
        .chars()
        .rev()
        .take_while(|ch| ch.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if api.is_empty() {
        return None;
    }
    let triple = android_triple(target_arch)?;
    let dir = PathBuf::from(ndk)
        .join("toolchains/llvm/prebuilt")
        .join(ndk_host())
        .join("sysroot/usr/lib")
        .join(triple)
        .join(api);
    dir.exists().then_some(dir)
}

fn android_builtins(target_arch: &str) -> Option<(PathBuf, String)> {
    let ndk = env::var_os("ANDROID_NDK_HOME").or_else(|| env::var_os("ANDROID_NDK_ROOT"))?;
    let prebuilt = PathBuf::from(ndk)
        .join("toolchains/llvm/prebuilt")
        .join(ndk_host())
        .join("lib/clang");
    let clang = std::fs::read_dir(prebuilt)
        .ok()?
        .flatten()
        .find(|entry| entry.path().is_dir())?
        .path();
    let dir = clang.join("lib/linux");
    let name = match target_arch {
        "aarch64" => "clang_rt.builtins-aarch64-android",
        "arm" => "clang_rt.builtins-arm-android",
        "x86_64" => "clang_rt.builtins-x86_64-android",
        "x86" => "clang_rt.builtins-i686-android",
        _ => return None,
    };
    dir.join(format!("lib{name}.a"))
        .exists()
        .then_some((dir, name.to_owned()))
}

fn android_libcxx_dir(target_arch: &str) -> Option<PathBuf> {
    let ndk = env::var_os("ANDROID_NDK_HOME").or_else(|| env::var_os("ANDROID_NDK_ROOT"))?;
    let host = if cfg!(target_os = "windows") {
        "windows-x86_64"
    } else if cfg!(target_os = "macos") {
        "darwin-x86_64"
    } else {
        "linux-x86_64"
    };
    let triple = match target_arch {
        "aarch64" => "aarch64-linux-android",
        "arm" => "arm-linux-androideabi",
        "x86_64" => "x86_64-linux-android",
        "x86" => "i686-linux-android",
        _ => return None,
    };
    let dir = PathBuf::from(ndk)
        .join("toolchains/llvm/prebuilt")
        .join(host)
        .join("sysroot/usr/lib")
        .join(triple);
    dir.exists().then_some(dir)
}

fn check_stamp(lib_dir: &Path, libs: &[String], target_os: &str, strict: bool) {
    let stamp = lib_dir.join("bssl-stamp.txt");
    println!("cargo:rerun-if-changed={}", stamp.display());
    let text = match std::fs::read_to_string(&stamp) {
        Ok(text) => text,
        Err(_) if strict => panic!(
            "BoringSSL stamp {} missing in the repository platform dir. Run the platform \
             build script (scripts/build-boringssl-win.sh / scripts/build-boringssl-android.sh) \
             to regenerate libraries and stamp.",
            stamp.display()
        ),
        Err(_) => {
            println!(
                "cargo:warning=BoringSSL stamp {} missing (MCLASH_BORINGSSL_LIB_DIR override); \
                 development builds skip revision/hash verification.",
                stamp.display()
            );
            return;
        }
    };
    let field = |name: &str| stamp_field(&text, name);
    let api = field("api=").and_then(|value| value.parse::<u32>().ok());
    if api != Some(EXPECTED_BORINGSSL_API) {
        panic!(
            "BoringSSL API mismatch: {} declares api={:?}, expected \
             {EXPECTED_BORINGSSL_API}. Rebuild BoringSSL from the matching Chromium tree.",
            stamp.display(),
            api
        );
    }
    if let Some(revision) = field("revision=")
        && revision != "unknown"
        && revision != EXPECTED_BORINGSSL_REVISION
    {
        panic!(
            "BoringSSL revision mismatch: {} declares {revision}, expected \
             {EXPECTED_BORINGSSL_REVISION}.",
            stamp.display()
        );
    }
    verify_stamp_hash(
        &stamp,
        field("lib_sha256="),
        lib_dir,
        &libs[0],
        "lib_sha256=",
        target_os,
        strict,
    );
    if let Some(lib) = libs.get(1) {
        verify_stamp_hash(
            &stamp,
            field("crypto_sha256="),
            lib_dir,
            lib,
            "crypto_sha256=",
            target_os,
            strict,
        );
    }
}

fn stamp_field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.strip_prefix(name))
        .map(str::trim)
}

fn verify_stamp_hash(
    stamp: &Path,
    expected: Option<&str>,
    lib_dir: &Path,
    lib: &str,
    key: &str,
    target_os: &str,
    strict: bool,
) {
    let path = library_path(lib_dir, lib, target_os);
    match expected {
        Some(expected) => {
            let actual = file_sha256(&path)
                .unwrap_or_else(|error| panic!("cannot hash {}: {error}", path.display()));
            if actual != expected {
                panic!(
                    "BoringSSL library hash mismatch for {}: stamp {key}{expected}, actual \
                     {actual}. Rebuild BoringSSL from the matching Chromium tree.",
                    path.display()
                );
            }
        }
        None if strict => panic!(
            "BoringSSL stamp {} missing {key}; rebuild BoringSSL with the platform script.",
            stamp.display()
        ),
        None => println!(
            "cargo:warning=BoringSSL stamp {} missing {key}; override build skips this hash check.",
            stamp.display()
        ),
    }
}

fn file_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn library_path(dir: &std::path::Path, lib: &str, target_os: &str) -> PathBuf {
    if target_os == "windows" {
        dir.join(format!("{lib}.lib"))
    } else {
        dir.join(format!("lib{lib}.a"))
    }
}

fn default_libs(target_os: &str) -> Vec<String> {
    if target_os == "windows" {
        vec!["boringssl".to_owned()]
    } else {
        vec!["ssl".to_owned(), "crypto".to_owned()]
    }
}

fn platform_dir(
    repo: &std::path::Path,
    target_os: &str,
    target_arch: &str,
) -> (PathBuf, Vec<String>) {
    let base = repo.join("third_party").join("boringssl");
    match (target_os, target_arch) {
        ("windows", "x86_64") => (base.join("win-x64"), vec!["boringssl".to_owned()]),
        ("android", "aarch64") => (
            base.join("android-arm64-v8a"),
            vec!["ssl".to_owned(), "crypto".to_owned()],
        ),
        ("android", "arm") => (
            base.join("android-armeabi-v7a"),
            vec!["ssl".to_owned(), "crypto".to_owned()],
        ),
        ("android", "x86_64") => (
            base.join("android-x86_64"),
            vec!["ssl".to_owned(), "crypto".to_owned()],
        ),
        ("linux", "x86_64") => (
            base.join("linux-x64"),
            vec!["ssl".to_owned(), "crypto".to_owned()],
        ),
        other => panic!("unsupported target for tls-boring-sys: {other:?}"),
    }
}
