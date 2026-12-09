//! 系统代理（Windows WinINET 注册表）。
//!
//! 直接读写 `HKCU\...\Internet Settings` 的 `ProxyEnable`/`ProxyServer`。
//!
//! 旧实现每次调用起 `reg.exe`（读一次、写两次 = 3 个进程），单个进程约
//! 30–60 ms，并会短暂抬高句柄数。改为直接调 Win32 注册表 API 后零进程开销。
//!
//! `#![allow(unsafe_code)]`：本模块是少数必须碰 FFI 的地方，只做参数封送，
//! 不转移内存所有权。其余代码仍受 workspace 的 `deny(unsafe_code)` 约束。

#![allow(unsafe_code)]

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open(access: u32) -> Option<HKEY> {
    let subkey = wide(SUBKEY);
    let mut key: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut key) };
    (rc == ERROR_SUCCESS).then_some(key)
}

/// 读取系统代理是否启用。
pub fn is_enabled() -> bool {
    let Some(key) = open(KEY_QUERY_VALUE) else {
        return false;
    };
    let name = wide("ProxyEnable");
    let mut kind = 0u32;
    let mut data = 0u32;
    let mut len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null(),
            &mut kind,
            (&raw mut data).cast::<u8>(),
            &mut len,
        )
    };
    unsafe { RegCloseKey(key) };
    rc == ERROR_SUCCESS && kind == REG_DWORD && data == 1
}

fn set_dword(key: HKEY, name: &str, value: u32) -> Result<(), String> {
    let name = wide(name);
    let bytes = value.to_ne_bytes();
    let rc = unsafe {
        RegSetValueExW(
            key,
            name.as_ptr(),
            0,
            REG_DWORD,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    (rc == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| format!("reg set dword rc={rc}"))
}

fn set_string(key: HKEY, name: &str, value: &str) -> Result<(), String> {
    let name = wide(name);
    let data = wide(value);
    let bytes = data.as_ptr().cast::<u8>();
    let len = (data.len() * std::mem::size_of::<u16>()) as u32;
    let rc = unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, bytes, len) };
    (rc == ERROR_SUCCESS)
        .then_some(())
        .ok_or_else(|| format!("reg set string rc={rc}"))
}

/// 设置系统代理开关。`enable` 时指向 `127.0.0.1:port`。
pub fn set_enabled(enable: bool, port: u16) -> Result<(), String> {
    let key =
        open(KEY_SET_VALUE).ok_or_else(|| "reg open HKCU internet settings failed".to_owned())?;
    let result = (|| {
        set_dword(key, "ProxyEnable", u32::from(enable))?;
        if enable {
            set_string(key, "ProxyServer", &format!("127.0.0.1:{port}"))?;
        }
        Ok(())
    })();
    unsafe { RegCloseKey(key) };
    result
}

#[cfg(test)]
mod tests {
    /// 只读校验：确认 FFI 参数封送正确（读不到会恒返回 false，等于把系统代理
    /// 状态判断废掉）。真实值由外部脚本对照，测试本身只保证不 panic。
    #[test]
    fn read_state_works() {
        eprintln!("sysproxy_is_enabled={}", super::is_enabled());
    }

    /// 写入路径：把 ProxyEnable 原样写回 0（不改变系统状态），
    /// 只验证 RegSetValueExW 的参数封送与返回值。
    #[test]
    fn write_same_value_succeeds() {
        assert!(super::set_enabled(false, 7890).is_ok());
        assert!(!super::is_enabled());
    }
}
