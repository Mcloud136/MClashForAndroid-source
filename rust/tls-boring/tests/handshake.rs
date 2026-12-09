//! 本地 TLS 服务器上的握手/读写/验证回归。

use std::{io, sync::Arc};

use rustls::client::danger::ServerCertVerifier;
use tls_boring::{ClientConfig, ConnectError, EchSettings};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

struct TestServer {
    addr: std::net::SocketAddr,
    cert_der: Vec<u8>,
    task: tokio::task::JoinHandle<()>,
}

async fn start_server(alpn: &[&[u8]], echo: bool) -> TestServer {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let cert_der = cert.der().to_vec();
    let key_der = signing_key.serialize_der();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.clone().into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_der).into(),
        )
        .expect("server cert");
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if !echo {
                    let mut sink = [0u8; 1024];
                    while let Ok(read) = tls.read(&mut sink).await {
                        if read == 0 {
                            break;
                        }
                    }
                    return;
                }
                let (mut reader, mut writer) = tokio::io::split(tls);
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                let read_task = tokio::spawn(async move {
                    let mut buffer = [0u8; 16 * 1024];
                    loop {
                        match reader.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if tx.send(buffer[..read].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
                while let Some(chunk) = rx.recv().await {
                    if writer.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown().await;
                read_task.abort();
            });
        }
    });
    TestServer {
        addr,
        cert_der,
        task,
    }
}

fn client_config(alpn: &[&[u8]]) -> ClientConfig {
    ClientConfig::new(alpn, EchSettings::Grease).expect("config")
}

#[tokio::test]
async fn handshake_alpn_and_echo() {
    let server = start_server(&[b"h2"], true).await;
    let tcp = TcpStream::connect(server.addr).await.expect("tcp");
    let stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |info| {
        assert!(!info.certificates.is_empty(), "should expose leaf cert");
        Ok(())
    })
    .await
    .expect("handshake");
    assert_eq!(stream.alpn_protocol(), Some(&b"h2"[..]));
    assert!(!stream.ech_accepted(), "grease only, no real ECH config");

    let payload: Vec<u8> = (0..1024usize * 1024 + 12_345)
        .map(|index| (index % 251) as u8)
        .collect();
    let expected = payload.clone();
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    let writer = tokio::spawn(async move {
        write_half.write_all(&payload).await.expect("write");
        write_half.shutdown().await.expect("shutdown");
    });
    let mut echoed = Vec::with_capacity(expected.len());
    let read_result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_half.read_to_end(&mut echoed),
    )
    .await;
    if read_result.is_err() {
        panic!(
            "echo timeout: echoed={} writer_finished={}",
            echoed.len(),
            writer.is_finished()
        );
    }
    read_result.expect("timeout").expect("read");
    writer.await.expect("writer");
    assert_eq!(echoed, expected, ">1 MiB echo must match");
    server.task.abort();
}

#[tokio::test]
async fn verification_rejection_blocks_stream() {
    let server = start_server(&[b"h2"], false).await;
    let tcp = TcpStream::connect(server.addr).await.expect("tcp");
    let result = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| {
        Err(io::Error::other("rejected by test verifier"))
    })
    .await;
    match result {
        Err(ConnectError::Verify(error)) => {
            assert!(error.to_string().contains("rejected"), "{error}");
        }
        other => panic!(
            "expected verify error, got {:?}",
            other.err().map(|e| e.to_string())
        ),
    }
    server.task.abort();
}

#[tokio::test]
async fn rustls_verifier_accepts_test_chain() {
    let server = start_server(&[b"h2"], false).await;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            server.cert_der.clone(),
        ))
        .expect("root");
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("verifier");
    let tcp = TcpStream::connect(server.addr).await.expect("tcp");
    let result = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, move |info| {
        let end_entity = rustls::pki_types::CertificateDer::from(info.certificates[0].clone());
        let intermediates: Vec<_> = info.certificates[1..]
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        let server_name =
            rustls::pki_types::ServerName::try_from("localhost").expect("server name");
        verifier
            .verify_server_cert(
                &end_entity,
                &intermediates,
                &server_name,
                &info.ocsp_response,
                rustls::pki_types::UnixTime::now(),
            )
            .map(|_| ())
            .map_err(|error| io::Error::other(format!("{error:?}")))
    })
    .await;
    assert!(result.is_ok(), "{:?}", result.err().map(|e| e.to_string()));
    server.task.abort();
}

#[tokio::test]
async fn rustls_verifier_rejects_wrong_name() {
    let server = start_server(&[b"h2"], false).await;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(
            server.cert_der.clone(),
        ))
        .expect("root");
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("verifier");
    let tcp = TcpStream::connect(server.addr).await.expect("tcp");
    // SNI 用 localhost 完成握手，但验证时按错误名字校验，应被拒。
    let result = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, move |info| {
        let end_entity = rustls::pki_types::CertificateDer::from(info.certificates[0].clone());
        let endpoints: Vec<_> = info.certificates[1..]
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from)
            .collect();
        let server_name =
            rustls::pki_types::ServerName::try_from("wrong.example").expect("server name");
        verifier
            .verify_server_cert(
                &end_entity,
                &endpoints,
                &server_name,
                &info.ocsp_response,
                rustls::pki_types::UnixTime::now(),
            )
            .map(|_| ())
            .map_err(|error| io::Error::other(format!("{error:?}")))
    })
    .await;
    assert!(matches!(result, Err(ConnectError::Verify(_))));
    server.task.abort();
}

#[tokio::test]
async fn h2_over_tls_stream_works() {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().to_vec().into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let mut connection = h2::server::handshake(tls).await.expect("h2 server");
        while let Some(request) = connection.accept().await {
            let (_request, mut respond) = request.expect("request");
            let response = http::Response::builder()
                .status(200)
                .body(())
                .expect("response");
            let mut send = respond
                .send_response(response, false)
                .expect("send response");
            send.send_data(bytes::Bytes::from_static(b"ok"), true)
                .expect("send body");
        }
    });

    let tcp = TcpStream::connect(addr).await.expect("tcp");
    let stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |info| {
        assert!(!info.certificates.is_empty());
        Ok(())
    })
    .await
    .expect("handshake");
    let (mut send_request, connection) = h2::client::handshake(stream).await.expect("h2 client");
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri("https://localhost/")
        .body(())
        .expect("request");
    let (response, _) = send_request
        .send_request(request, true)
        .expect("send request");
    let response = response.await.expect("response");
    assert_eq!(response.status(), 200);
    let mut body = response.into_body();
    let data = body.data().await.expect("body").expect("data");
    assert_eq!(&data[..], b"ok");
    driver.abort();
    server_task.abort();
}

// ==== 阶段 1 覆盖补充：关闭/EOF、背压、验证不泄流、ECH、ClientHello 基线 ====

use std::time::Duration;

struct Fixture {
    addr: std::net::SocketAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    listener: TcpListener,
}

async fn fixture(alpn: &[&[u8]]) -> Fixture {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("rcgen");
    let cert_der = cert.der().to_vec();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der.into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    Fixture {
        addr,
        acceptor,
        listener,
    }
}

#[tokio::test]
async fn client_close_notify_is_clean_eof() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("server handshake");
        let mut ping = [0u8; 4];
        tls.read_exact(&mut ping).await.expect("client payload");
        assert_eq!(&ping, b"ping");
        let mut probe = [0u8; 1];
        let clean = matches!(tls.read(&mut probe).await, Ok(0));
        eof_tx.send(clean).expect("send eof flag");
        tls.shutdown().await.expect("server shutdown");
    });

    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let mut stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| Ok(()))
        .await
        .expect("handshake");
    stream.write_all(b"ping").await.expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut rest))
        .await
        .expect("timeout")
        .expect("read");
    assert!(rest.is_empty(), "no application data after close");
    assert!(
        eof_rx.await.expect("eof signal"),
        "server must observe close_notify as clean EOF"
    );
    server.await.expect("server");
}

#[tokio::test]
async fn abrupt_peer_eof_is_unexpected_eof() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("server handshake");
        // 给客户端留出完成握手的窗口，然后不发送 close_notify 直接断开。
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(tls);
    });

    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let mut stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| Ok(()))
        .await
        .expect("handshake");
    let mut probe = [0u8; 1];
    let error = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut probe))
        .await
        .expect("timeout")
        .expect_err("abrupt EOF must not look like a clean close");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
    server.await.expect("server");
}

#[tokio::test]
async fn verification_failure_sends_no_application_data() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let (bytes_tx, bytes_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        // 客户端在 Finished 之后立即因验证失败断开，服务端可能先看到 EOF。
        let Ok(mut tls) = acceptor.accept(tcp).await else {
            let _ = bytes_tx.send(0);
            return;
        };
        let mut total = 0usize;
        let mut buffer = [0u8; 4096];
        loop {
            match tls.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => total += read,
            }
        }
        let _ = bytes_tx.send(total);
    });

    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let result = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| {
        Err(io::Error::other("rejected by test verifier"))
    })
    .await;
    assert!(matches!(result, Err(ConnectError::Verify(_))));
    let received = tokio::time::timeout(Duration::from_secs(10), bytes_rx)
        .await
        .expect("timeout")
        .expect("byte count");
    assert_eq!(received, 0, "verify failure must not emit application data");
    server.await.expect("server");
}

#[tokio::test]
async fn outbound_high_water_blocks_while_peer_is_not_reading() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<usize>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("server handshake");
        gate_rx.await.expect("gate");
        let mut total = 0usize;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            match tls.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => total += read,
            }
        }
        done_tx.send(total).expect("send total");
    });

    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let mut stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| Ok(()))
        .await
        .expect("handshake");
    const TOTAL: usize = 16 * 1024 * 1024;
    let writer = tokio::spawn(async move {
        let payload = vec![0x5au8; TOTAL];
        stream.write_all(&payload).await.expect("write");
        stream.shutdown().await.expect("shutdown");
        // 等服务端读完再关闭 socket，避免未读的 close_notify 触发 RST 截断尾部数据。
        let _ = release_rx.await;
    });
    // 对端不读时，写路径必须在出站高水位处停住而不是无界缓冲。
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !writer.is_finished(),
        "write must block once the outbound high-water mark is reached"
    );
    gate_tx.send(()).expect("open gate");
    let received = tokio::time::timeout(Duration::from_secs(30), done_rx)
        .await
        .expect("timeout")
        .expect("total");
    assert_eq!(received, TOTAL);
    release_tx.send(()).expect("release writer");
    tokio::time::timeout(Duration::from_secs(10), writer)
        .await
        .expect("writer timeout")
        .expect("writer");
    server.await.expect("server");
}

#[tokio::test]
async fn split_write_survives_dropped_read_half() {
    let server = start_server(&[b"h2"], false).await;
    let tcp = TcpStream::connect(server.addr).await.expect("tcp");
    let stream = tls_boring::connect(&client_config(&[b"h2"]), "localhost", tcp, |_| Ok(()))
        .await
        .expect("handshake");
    let (mut read_half, mut write_half) = tokio::io::split(stream);
    // 读半部先注册读就绪 waker，然后中途取消并释放。
    let read_task = tokio::spawn(async move {
        let mut probe = [0u8; 1];
        let _ = read_half.read(&mut probe).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    read_task.abort();
    let _ = read_task.await;
    // 读半部消失后，写半部仍应完成大流量冲刷与关闭（服务端为 sink 读取）。
    let payload = vec![0x5au8; 1024 * 1024];
    tokio::time::timeout(Duration::from_secs(10), async {
        write_half.write_all(&payload).await.expect("write");
        write_half.shutdown().await.expect("shutdown");
    })
    .await
    .expect("write half must not hang after read half drop");
    server.task.abort();
}

/// 读取并返回 (完整 TLS 记录字节, ClientHello 握手消息)。
async fn read_client_hello(io: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut wire = Vec::new();
    let mut handshake = Vec::new();
    loop {
        let mut header = [0u8; 5];
        io.read_exact(&mut header).await?;
        wire.extend_from_slice(&header);
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut payload = vec![0u8; record_len];
        io.read_exact(&mut payload).await?;
        wire.extend_from_slice(&payload);
        if header[0] == 22 {
            handshake.extend_from_slice(&payload);
        }
        if handshake.len() >= 4 {
            let message_len =
                u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if handshake.len() >= 4 + message_len {
                handshake.truncate(4 + message_len);
                return Ok((wire, handshake));
            }
        }
        if wire.len() > 1 << 20 {
            return Err(io::Error::other("ClientHello exceeds 1 MiB"));
        }
    }
}

/// 经本地代理完成一次握手并返回 ClientHello；不依赖外部网络。
async fn capture_hello(ech: EchSettings) -> Vec<u8> {
    let backend = start_server(&[b"h2"], true).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
    let proxy_addr = proxy.local_addr().expect("proxy addr");
    let backend_addr = backend.addr;
    let (hello_tx, hello_rx) = tokio::sync::oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.expect("proxy accept");
        let mut upstream = TcpStream::connect(backend_addr).await.expect("upstream");
        let (wire, hello) = read_client_hello(&mut client).await.expect("clienthello");
        let _ = hello_tx.send(hello);
        upstream
            .write_all(&wire)
            .await
            .expect("forward clienthello");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let config = ClientConfig::new(&[b"h2"], ech).expect("config");
    let tcp = TcpStream::connect(proxy_addr).await.expect("tcp");
    let mut stream = tls_boring::connect(&config, "localhost", tcp, |_| Ok(()))
        .await
        .expect("handshake");
    stream.write_all(b"x").await.expect("write");
    let mut echo = [0u8; 1];
    stream.read_exact(&mut echo).await.expect("read");
    assert_eq!(&echo, b"x");
    stream.shutdown().await.expect("shutdown");
    let hello = tokio::time::timeout(Duration::from_secs(10), hello_rx)
        .await
        .expect("hello timeout")
        .expect("hello");
    proxy_task.abort();
    backend.task.abort();
    hello
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

fn read_u16(buf: &[u8], offset: &mut usize) -> u16 {
    let value = u16::from_be_bytes([buf[*offset], buf[*offset + 1]]);
    *offset += 2;
    value
}

fn read_u16_list(body: &[u8]) -> Vec<u16> {
    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
    assert_eq!(len + 2, body.len(), "length-prefixed u16 list");
    body[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect()
}

fn parse_sni(body: &[u8]) -> String {
    let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut offset = 2;
    let end = 2 + list_len;
    while offset < end {
        let kind = body[offset];
        let len = u16::from_be_bytes([body[offset + 1], body[offset + 2]]) as usize;
        if kind == 0 {
            return String::from_utf8_lossy(&body[offset + 3..offset + 3 + len]).into_owned();
        }
        offset += 3 + len;
    }
    panic!("server_name list has no host_name entry");
}

struct ParsedHello {
    legacy_version: u16,
    session_id_len: usize,
    ciphers: Vec<u16>,
    compressions: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedHello {
    fn ext(&self, kind: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(ext_type, _)| *ext_type == kind)
            .map(|(_, body)| body.as_slice())
    }
}

fn parse_client_hello(handshake: &[u8]) -> ParsedHello {
    assert_eq!(handshake[0], 1, "handshake type must be ClientHello");
    let body_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    let body = &handshake[4..4 + body_len];
    let mut offset = 0;
    let legacy_version = read_u16(body, &mut offset);
    offset += 32; // random
    let session_id_len = body[offset] as usize;
    offset += 1 + session_id_len;
    let cipher_len = read_u16(body, &mut offset) as usize;
    let ciphers = (0..cipher_len / 2)
        .map(|_| read_u16(body, &mut offset))
        .collect();
    let compression_len = body[offset] as usize;
    offset += 1;
    let compressions = body[offset..offset + compression_len].to_vec();
    offset += compression_len;
    let extension_len = read_u16(body, &mut offset) as usize;
    let end = offset + extension_len;
    let mut extensions = Vec::new();
    while offset < end {
        let ext_type = read_u16(body, &mut offset);
        let ext_len = read_u16(body, &mut offset) as usize;
        extensions.push((ext_type, body[offset..offset + ext_len].to_vec()));
        offset += ext_len;
    }
    assert_eq!(offset, end, "extension vector length must be exact");
    ParsedHello {
        legacy_version,
        session_id_len,
        ciphers,
        compressions,
        extensions,
    }
}

const M158_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

const M158_GROUPS: [u16; 4] = [4588, 29, 23, 24];

const M158_SIGALGS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

fn assert_m158_fingerprint(handshake: &[u8]) {
    let hello = parse_client_hello(handshake);
    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.session_id_len, 32);
    assert_eq!(hello.compressions, vec![0]);
    assert!(
        !hello.ciphers.contains(&0x00ff),
        "Chrome must not send SCSV"
    );

    let real_ciphers: Vec<u16> = hello
        .ciphers
        .iter()
        .copied()
        .filter(|value| !is_grease(*value))
        .collect();
    assert_eq!(real_ciphers, M158_CIPHERS, "cipher order/content");
    assert_eq!(
        hello
            .ciphers
            .iter()
            .filter(|value| is_grease(**value))
            .count(),
        1,
        "exactly one GREASE cipher"
    );

    assert_eq!(hello.extensions.len(), 19, "19 extensions (incl. GREASE)");
    assert_eq!(
        hello
            .extensions
            .iter()
            .filter(|(ext_type, _)| is_grease(*ext_type))
            .count(),
        2,
        "two GREASE extensions"
    );
    let mut ext_types: Vec<u16> = hello
        .extensions
        .iter()
        .map(|(ext_type, _)| *ext_type)
        .filter(|ext_type| !is_grease(*ext_type))
        .collect();
    ext_types.sort_unstable();
    assert_eq!(
        ext_types,
        vec![
            0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 51764, 65037, 65281
        ],
        "extension set must match M158"
    );
    assert!(hello.ext(0x0015).is_none(), "no padding");

    assert_eq!(parse_sni(hello.ext(0).expect("SNI")), "localhost");
    assert_eq!(
        hello.ext(16).expect("ALPN"),
        &[0x00, 0x03, 0x02, b'h', b'2'],
        "ALPN is h2-only (XHTTP constraint)"
    );
    assert_eq!(
        hello.ext(17613).expect("ALPS"),
        &[0x00, 0x03, 0x02, 0x68, 0x32],
        "ALPS body must be 0003026832"
    );

    let groups = read_u16_list(hello.ext(10).expect("supported_groups"));
    assert_eq!(groups.len(), 5);
    assert!(is_grease(groups[0]));
    assert_eq!(&groups[1..], &M158_GROUPS);

    let key_share = hello.ext(51).expect("key_share");
    assert_eq!(key_share.len(), 1263, "key_share body size");
    let mut offset = 2;
    let mut share_groups = Vec::new();
    let mut share_lengths = Vec::new();
    while offset < key_share.len() {
        let group = read_u16(key_share, &mut offset);
        let key_len = read_u16(key_share, &mut offset) as usize;
        share_groups.push(group);
        share_lengths.push(key_len);
        offset += key_len;
    }
    assert_eq!(offset, key_share.len());
    assert_eq!(share_groups.len(), 3);
    assert!(is_grease(share_groups[0]));
    assert_eq!(&share_groups[1..], &[4588, 29]);
    assert_eq!(share_lengths[1], 1216, "X25519MLKEM768 share");
    assert_eq!(share_lengths[2], 32, "X25519 share");

    let sigalgs = read_u16_list(hello.ext(13).expect("signature_algorithms"));
    assert_eq!(sigalgs.len(), 12);
    assert!(is_grease(sigalgs[0]));
    assert_eq!(&sigalgs[1..], &M158_SIGALGS);

    let versions = hello.ext(43).expect("supported_versions");
    assert_eq!(versions[0] as usize, versions.len() - 1);
    let versions: Vec<u16> = versions[1..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    assert_eq!(versions.len(), 3);
    assert!(is_grease(versions[0]));
    assert_eq!(&versions[1..], &[0x0304, 0x0303]);

    assert_eq!(
        hello.ext(5).expect("status_request"),
        &[0x01, 0x00, 0x00, 0x00, 0x00]
    );
    assert!(hello.ext(18).expect("SCT").is_empty());
    assert!(hello.ext(35).expect("session_ticket").is_empty());
    assert_eq!(hello.ext(65281).expect("renegotiation_info"), &[0x00]);
    assert_eq!(hello.ext(11).expect("ec_point_formats"), &[0x01, 0x00]);
    assert_eq!(hello.ext(45).expect("psk_modes"), &[0x01, 0x01]);
    assert_eq!(
        hello.ext(27).expect("compress_certificate"),
        &[0x02, 0x00, 0x02],
        "brotli only"
    );

    let trust_anchors = hello.ext(51764).expect("trust_anchors");
    assert_eq!(trust_anchors.len(), 186);
    assert_eq!(
        u16::from_be_bytes([trust_anchors[0], trust_anchors[1]]) as usize,
        184
    );
    assert_eq!(
        &trust_anchors[2..8],
        &[0x05, 0x82, 0xdf, 0x13, 0x02, 0x01],
        "first CRS trust anchor ID"
    );
    assert_eq!(trust_anchors.last(), Some(&0x0f));

    // ECH GREASE（RFC 9849 ClientECH outer）：type=0, kdf/aead, config_id,
    // enc(X25519, 32B), payload。长度由 BoringSSL 随机选择 186/218/250/282。
    let ech = hello.ext(65037).expect("ECH GREASE");
    assert!(
        [186usize, 218, 250, 282].contains(&ech.len()),
        "unexpected GREASE ECH body length {}",
        ech.len()
    );
    assert_eq!(ech[0], 0, "outer ClientECH type");
    assert_eq!(u16::from_be_bytes([ech[1], ech[2]]), 0x0001, "HKDF-SHA256");
    let aead = u16::from_be_bytes([ech[3], ech[4]]);
    assert!(aead == 0x0001 || aead == 0x0003, "AES-GCM or ChaCha20");
    assert_eq!(
        u16::from_be_bytes([ech[6], ech[7]]) as usize,
        32,
        "enc length"
    );
    let payload_len = u16::from_be_bytes([ech[40], ech[41]]) as usize;
    assert_eq!(42 + payload_len, ech.len());
    assert_eq!(payload_len % 32, 16, "payload = 32k + AEAD tag");
}

#[tokio::test]
async fn clienthello_matches_m158_baseline() {
    let hello = capture_hello(EchSettings::Grease).await;
    assert_m158_fingerprint(&hello);
}

#[tokio::test]
async fn ech_off_omits_ech_extension() {
    let hello = capture_hello(EchSettings::Off).await;
    let parsed = parse_client_hello(&hello);
    assert!(
        parsed.ext(65037).is_none(),
        "ech: off must not send ECH or ECH GREASE"
    );
    assert_eq!(
        parsed.extensions.len(),
        18,
        "one extension less than GREASE"
    );
    // 其余扩展集合不变。
    assert_eq!(
        parsed.ext(17613).expect("ALPS"),
        &[0x00, 0x03, 0x02, 0x68, 0x32]
    );
    assert_eq!(parsed.ext(51764).expect("trust_anchors").len(), 186);
    assert_eq!(parse_sni(parsed.ext(0).expect("SNI")), "localhost");
}

/// 构造一个只含 X25519 ECHConfig 的 ECHConfigList（RFC 9849 结构）。
fn ech_config_list(kem: u16, public_name: &str) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.push(0x2a); // config_id
    contents.extend_from_slice(&kem.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes()); // public_key
    contents.extend_from_slice(&[7u8; 32]);
    contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    contents.push(0); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions

    let mut config = Vec::new();
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);

    let mut list = Vec::new();
    list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    list.extend_from_slice(&config);
    list
}

#[tokio::test]
async fn ech_real_config_is_rejected_without_downgrade() {
    let backend = start_server(&[b"h2"], false).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy bind");
    let proxy_addr = proxy.local_addr().expect("proxy addr");
    let backend_addr = backend.addr;
    let (hello_tx, hello_rx) = tokio::sync::oneshot::channel();
    let proxy_task = tokio::spawn(async move {
        let (mut client, _) = proxy.accept().await.expect("proxy accept");
        let mut upstream = TcpStream::connect(backend_addr).await.expect("upstream");
        let (wire, hello) = read_client_hello(&mut client).await.expect("clienthello");
        let _ = hello_tx.send(hello);
        upstream
            .write_all(&wire)
            .await
            .expect("forward clienthello");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let list = ech_config_list(0x0020, "cover.example");
    let config = ClientConfig::new(
        &[b"h2"],
        EchSettings::Config {
            list,
            strict: false,
        },
    )
    .expect("config");
    let tcp = TcpStream::connect(proxy_addr).await.expect("tcp");
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        tls_boring::connect(&config, "localhost", tcp, |_| Ok(())),
    )
    .await
    .expect("timeout");
    match result {
        Err(ConnectError::EchRejected {
            retry_configs,
            detail,
        }) => {
            assert!(detail.contains("ECH_REJECTED"), "{detail}");
            assert!(
                retry_configs.is_empty(),
                "rustls 测试服务器不发送 retry configs"
            );
        }
        other => panic!(
            "expected ECH_REJECTED, got {:?}",
            other.err().map(|error| error.to_string())
        ),
    }

    let hello = tokio::time::timeout(Duration::from_secs(10), hello_rx)
        .await
        .expect("hello timeout")
        .expect("hello");
    let parsed = parse_client_hello(&hello);
    assert_eq!(
        parse_sni(parsed.ext(0).expect("SNI")),
        "cover.example",
        "outer SNI must be the ECH public_name"
    );
    let ech = parsed.ext(65037).expect("real ECH extension");
    assert_eq!(ech[0], 0, "outer ClientECH");
    assert_eq!(ech[5], 0x2a, "config_id from ECHConfig");
    // 真实 ECH 的密文长度取决于 EncodedClientHelloInner，可与 GREASE 长度重合；
    // 上面已用 ECH_REJECTED + config_id + public_name 证明其为真实配置。
    let enc_len = u16::from_be_bytes([ech[6], ech[7]]) as usize;
    assert_eq!(enc_len, 32, "X25519 encapsulated key");
    proxy_task.abort();
    backend.task.abort();
}

#[tokio::test]
async fn ech_unusable_config_strict_rejects_locally() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    // 0x1234 不是 BoringSSL 支持的 ECH KEM（当前仅 X25519）。
    let config = ClientConfig::new(
        &[b"h2"],
        EchSettings::Config {
            list: ech_config_list(0x1234, "cover.example"),
            strict: true,
        },
    )
    .expect("config");
    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let result = tls_boring::connect(&config, "localhost", tcp, |_| Ok(())).await;
    match result {
        Err(ConnectError::EchConfigUnusable { detail }) => {
            assert!(detail.contains("UNUSABLE_ECH_CONFIG_LIST"), "{detail}");
        }
        other => panic!(
            "expected UNUSABLE_ECH_CONFIG_LIST, got {:?}",
            other.err().map(|error| error.to_string())
        ),
    }
    server.abort();
}

#[tokio::test]
async fn ech_unusable_config_non_strict_falls_back_to_grease() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.expect("server handshake");
        let mut sink = [0u8; 1024];
        while let Ok(read) = tls.read(&mut sink).await {
            if read == 0 {
                break;
            }
        }
    });
    let config = ClientConfig::new(
        &[b"h2"],
        EchSettings::Config {
            list: ech_config_list(0x1234, "cover.example"),
            strict: false,
        },
    )
    .expect("config");
    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let mut stream = tls_boring::connect(&config, "localhost", tcp, |_| Ok(()))
        .await
        .expect("non-strict must fall back to GREASE");
    assert!(!stream.ech_accepted());
    assert_eq!(stream.alpn_protocol(), Some(&b"h2"[..]));
    stream.shutdown().await.expect("shutdown");
    server.await.expect("server");
}

#[tokio::test]
async fn ech_malformed_config_list_is_rejected() {
    let server_fixture = fixture(&[b"h2"]).await;
    let acceptor = server_fixture.acceptor.clone();
    let listener = server_fixture.listener;
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = acceptor.accept(tcp).await;
        }
    });
    // 外层长度 5 但内容不足一个 ECHConfig。
    let config = ClientConfig::new(
        &[b"h2"],
        EchSettings::Config {
            list: vec![0x00, 0x05, 0xfe, 0x0d, 0x00],
            strict: false,
        },
    )
    .expect("config");
    let tcp = TcpStream::connect(server_fixture.addr).await.expect("tcp");
    let result = tls_boring::connect(&config, "localhost", tcp, |_| Ok(())).await;
    match result {
        Err(ConnectError::EchConfigUnusable { detail }) => {
            assert!(detail.contains("ECH"), "{detail}");
        }
        other => panic!(
            "expected ECH config parse error, got {:?}",
            other.err().map(|error| error.to_string())
        ),
    }
    server.abort();
}
