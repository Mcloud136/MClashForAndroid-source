use jni::JNIEnv;
use jni::objects::{JObject, JValue};
use jni::sys::{jint, jlong, jstring};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn version_string() -> String {
    format!("Rust core {} (JNI OK)", env!("CARGO_PKG_VERSION"))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_spike_NativeBridge_version(
    env: JNIEnv,
    _this: JObject,
) -> jstring {
    let result = catch_unwind(AssertUnwindSafe(version_string));
    match result {
        Ok(value) => match env.new_string(value) {
            Ok(java_string) => java_string.into_raw(),
            Err(_) => std::ptr::null_mut(),
        },
        Err(_) => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_spike_NativeBridge_noop(
    _env: JNIEnv,
    _this: JObject,
) -> jint {
    0
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_cn_mcloud_mclash_spike_NativeBridge_benchCallback(
    mut env: JNIEnv,
    this: JObject,
    count: jint,
) -> jlong {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let start = std::time::Instant::now();
        for index in 0..count {
            let call = env.call_method(
                &this,
                "onProtectCallback",
                "(I)V",
                &[JValue::Int(index)],
            );
            if call.is_err() {
                return -1;
            }
        }
        i64::try_from(start.elapsed().as_nanos()).unwrap_or(i64::MAX)
    }));
    result.unwrap_or(-1)
}

#[cfg(test)]
mod tests {
    use super::version_string;

    #[test]
    fn version_contains_jni_marker() {
        assert!(version_string().contains("JNI OK"));
    }
}
