//! PoC 探针：用与 Chromium 等价的配置发起 TLS 握手，供 ClientHello 抓包对照。
//!
//! 用法：`cargo run -p tls-boring --example clienthello -- <host:port> <sni> [ech_config_b64] [strict]`
//! - 目标为只读抓包服务器（读到 ClientHello 即关闭）时，握手以 EOF 结束属预期；
//! - 提供 ECH 配置（base64 ECHConfigList）时走真实 ECH，否则发送 ECH GREASE；
//! - 追加 `strict` 时按 strict ECH 发起握手（仅与 ECH 配置一起使用）。

use std::process::ExitCode;
use tls_boring::{ClientConfig, EchSettings};

#[tokio::main]
async fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(sni)) = (args.next(), args.next()) else {
        eprintln!("usage: clienthello <host:port> <sni> [ech_config_b64]");
        return ExitCode::from(2);
    };
    let Some((host, port)) = addr.rsplit_once(':') else {
        eprintln!("invalid address: {addr}");
        return ExitCode::from(2);
    };
    let Ok(port) = port.parse::<u16>() else {
        eprintln!("invalid port: {addr}");
        return ExitCode::from(2);
    };
    let Ok(mut addrs) = tokio::net::lookup_host((host, port)).await else {
        eprintln!("resolve failed: {host}");
        return ExitCode::FAILURE;
    };
    let Some(remote) = addrs.next() else {
        eprintln!("no address for {host}");
        return ExitCode::FAILURE;
    };
    let ech = match args.next() {
        Some(encoded) => match decode_b64(&encoded) {
            Some(list) => {
                let strict = args.next().is_some_and(|flag| flag == "strict");
                EchSettings::Config { list, strict }
            }
            None => {
                eprintln!("invalid ECH config base64");
                return ExitCode::from(2);
            }
        },
        None => EchSettings::Grease,
    };
    let config = match ClientConfig::new(&[b"h2"], ech) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("config failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    let Ok(tcp) = tokio::net::TcpStream::connect(remote).await else {
        eprintln!("tcp connect failed");
        return ExitCode::FAILURE;
    };
    match tls_boring::connect(&config, &sni, tcp, |_| Ok(())).await {
        Ok(stream) => {
            println!(
                "handshake ok alpn={:?} ech_accepted={} brotli_decompressions={}",
                stream
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned()),
                stream.ech_accepted(),
                tls_boring::brotli_decompression_count()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!(
                "handshake ended: {error} brotli_decompressions={}",
                tls_boring::brotli_decompression_count()
            );
            ExitCode::SUCCESS
        }
    }
}

fn decode_b64(input: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes().filter(|byte| *byte != b'=') {
        let value = TABLE.iter().position(|entry| *entry == byte)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}
