//! FlClash 线协议：u32 小端长度前缀 + UTF-8 JSON。
//!
//! 与 FlClash `core/server.go` / `plugins/rust_api/rust/src/ipc/frame.rs` 完全一致：
//! - 请求：`{id?, method, arguments}`（单帧）
//! - 响应：`{id?, result, error?, file?}`（单帧）
//! - 事件批：`{method:"message", arguments:[{type, data}, ...]}`（单帧，无 id）
//!
//! 本模块只做编解码与帧读写，不持有连接状态。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 单帧上限（同 FlClash maxIPCFrameSize）。
pub const MAX_FRAME: usize = 64 * 1024 * 1024;

/// FlClash 方法调用（宿主 → 核心）。
#[derive(Debug, Clone, Deserialize)]
pub struct MethodCall {
    #[serde(default)]
    pub id: Option<String>,
    pub method: String,
    #[serde(default)]
    pub arguments: Value,
}

/// FlClash 方法错误。
#[derive(Debug, Clone, Serialize)]
pub struct MethodError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

/// FlClash 方法响应（核心 → 宿主）。
#[derive(Debug, Clone, Serialize)]
pub struct MethodResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub result: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<MethodError>,
}

impl MethodResponse {
    /// 成功响应（result 为 null 时序列化为 `"result":null`，command 类方法用）。
    pub fn ok(id: Option<String>, result: Value) -> Self {
        Self {
            id,
            result,
            error: None,
        }
    }

    /// 错误响应。
    pub fn err(id: Option<String>, code: &str, message: impl Into<String>) -> Self {
        Self {
            id,
            result: Value::Null,
            error: Some(MethodError {
                code: code.to_owned(),
                message: message.into(),
                details: None,
            }),
        }
    }
}

/// 事件批包络（核心 → 宿主，method 固定 "message"）。
#[derive(Debug, Clone, Serialize)]
pub struct MessageBatch<'a> {
    pub method: &'static str,
    pub arguments: &'a [Event],
}

/// 单条事件。
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: String,
    pub data: Value,
}

impl Event {
    pub fn new(kind: &str, data: Value) -> Self {
        Self {
            kind: kind.to_owned(),
            data,
        }
    }
}

/// 编码一帧：u32 小端长度 + payload。
///
/// # Errors
///
/// payload 超过 [`MAX_FRAME`] 时返回错误。
pub fn encode_frame(payload: &[u8]) -> std::io::Result<Vec<u8>> {
    if payload.len() > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("IPC frame exceeds {MAX_FRAME} bytes"),
        ));
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// 写一帧 JSON 值。
pub async fn write_json<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let frame = encode_frame(&payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// 读一帧 payload（不含长度前缀）。
///
/// # Errors
///
/// EOF、长度超限或读取失败时返回错误。
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    // 帧边界上的 EOF 才是「对端正常关闭」；进入帧内部后的 EOF 一律是截断，
    // 由 read_full 映射成 InvalidData，落到 SessionEnd::Io 走 warn + 退避。
    if reader.read(&mut header[..1]).await? == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "peer closed at frame boundary",
        ));
    }
    crate::protocol::read_full(reader, &mut header[1..]).await?;
    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("IPC frame exceeds {MAX_FRAME} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    crate::protocol::read_full(reader, &mut payload).await?;
    Ok(payload)
}

/// 读一帧并解析为方法调用。
pub async fn read_call<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<MethodCall> {
    let payload = read_frame(reader).await?;
    serde_json::from_slice(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_header_is_little_endian() {
        let frame = encode_frame(b"hello").expect("encode");
        assert_eq!(&frame[..4], &[5, 0, 0, 0]);
        assert_eq!(&frame[4..], b"hello");
    }

    /// 帧边界上的 EOF = 对端正常关闭（GUI 退出）。
    #[tokio::test]
    async fn eof_at_frame_boundary_is_unexpected_eof() {
        let mut empty: &[u8] = &[];
        let err = read_frame(&mut empty).await.expect_err("must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    /// 帧内 EOF = 截断（GUI 崩溃/断电），必须是 InvalidData。
    ///
    /// 这是 SessionEnd 分级的判据：若这里退化成 UnexpectedEof，服务层会把
    /// 崩溃当成正常关闭，只 info 一句就静默重连，永远不报警。
    #[tokio::test]
    async fn truncated_header_is_invalid_data() {
        let mut half: &[u8] = &[5, 0];
        let err = read_frame(&mut half).await.expect_err("must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    /// 长度头完整但载荷不足，同样是截断。
    #[tokio::test]
    async fn truncated_payload_is_invalid_data() {
        let mut frame: &[u8] = &[10, 0, 0, 0, b'a', b'b'];
        let err = read_frame(&mut frame).await.expect_err("must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("truncated"), "{err}");
    }

    #[tokio::test]
    async fn complete_frame_roundtrips() {
        let bytes = encode_frame(b"hello").expect("encode");
        let mut reader: &[u8] = &bytes;
        assert_eq!(read_frame(&mut reader).await.expect("read"), b"hello");
    }

    #[test]
    fn response_ok_serializes_null_result() {
        let resp = MethodResponse::ok(Some("1".into()), Value::Null);
        let json = serde_json::to_string(&resp).expect("serialize");
        assert!(json.contains("\"result\":null"));
        assert!(json.contains("\"id\":\"1\""));
        assert!(!json.contains("error"));
    }

    #[test]
    fn response_err_omits_null_details() {
        let resp = MethodResponse::err(Some("2".into()), "not_implemented", "nope");
        let json = serde_json::to_string(&resp).expect("serialize");
        assert!(json.contains("\"code\":\"not_implemented\""));
        assert!(!json.contains("details"));
    }

    #[test]
    fn call_parses_missing_arguments() {
        let call: MethodCall =
            serde_json::from_str(r#"{"id":"3","method":"core.initialized"}"#).expect("parse");
        assert_eq!(call.method, "core.initialized");
        assert!(call.arguments.is_null());
    }

    #[test]
    fn event_batch_shape() {
        let events = vec![Event::new(
            "delay",
            serde_json::json!({"name":"a","value":1}),
        )];
        let batch = MessageBatch {
            method: "message",
            arguments: &events,
        };
        let json = serde_json::to_string(&batch).expect("serialize");
        assert!(json.contains("\"method\":\"message\""));
        assert!(json.contains("\"type\":\"delay\""));
    }

    #[tokio::test]
    async fn frame_roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let value = serde_json::json!({"id":"9","method":"proxy.list","arguments":{}});
        write_json(&mut a, &value).await.expect("write");
        let payload = read_frame(&mut b).await.expect("read");
        let parsed: Value = serde_json::from_slice(&payload).expect("parse");
        assert_eq!(parsed, value);
    }

    #[tokio::test]
    async fn rejects_oversized_frame() {
        let header = ((MAX_FRAME + 1) as u32).to_le_bytes();
        let mut cursor = std::io::Cursor::new(header.to_vec());
        let err = read_frame(&mut cursor).await.expect_err("too large");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}
