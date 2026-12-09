//! 实机面板测试（G2b P5 §7.2 非破坏性序 1/5）。
//!
//! 默认 `#[ignore]`，普通 `cargo test` 不运行；仅在提供测试凭据 env 时手动运行：
//! ```text
//! MCLOUD_TEST_EMAIL=... MCLOUD_TEST_PASSWORD=... \
//!   cargo test -p client-panel --test real_panel -- --ignored --nocapture --test-threads=1
//! ```
//! 凭据仅经 env 瞬时注入（禁入库/禁日志）；用 `login_silent` 不触 keyring（无侵入）；
//! `subscribe_url` 与登录邮箱明文禁打印，只断言不输出。错密码探针仅 1 次（限流 5 次/60min）。

use client_panel::auth::AuthService;
use client_panel::error::PanelErrorCategory;

/// 从 env 读测试凭据；缺失返回 None（测试优雅跳过）。
fn creds() -> Option<(String, String)> {
    let email = std::env::var("MCLOUD_TEST_EMAIL").ok()?;
    let password = std::env::var("MCLOUD_TEST_PASSWORD").ok()?;
    if email.is_empty() || password.is_empty() {
        return None;
    }
    Some((email, password))
}

/// 序 1：登录→info→getSubscribe，AccountView 字段正确＋email 主键＋非空 URL（禁打印 URL）。
#[tokio::test]
#[ignore = "real-machine: needs MCLOUD_TEST_EMAIL/MCLOUD_TEST_PASSWORD"]
async fn real_login_info_subscribe() {
    let Some((email, password)) = creds() else {
        eprintln!("[real] skipped: MCLOUD_TEST_EMAIL/MCLOUD_TEST_PASSWORD not set");
        return;
    };
    let auth = AuthService::new().expect("auth service");

    let account = auth.login_silent(&email, &password).await.expect("login");
    assert!(!account.email_masked.is_empty(), "email_masked empty");
    assert!(
        account.transfer_enable > 0,
        "transfer_enable must be positive"
    );
    assert!(account.upload >= 0, "upload negative");
    assert!(account.download >= 0, "download negative");
    assert!(account.alive_ip >= 0, "alive_ip negative");
    assert!(account.balance >= 0.0, "balance negative");
    assert!(
        auth.is_authenticated().await,
        "not authenticated after login"
    );

    let info = auth.fetch_account().await.expect("info");
    assert!(!info.email_masked.is_empty(), "info email_masked empty");
    assert!(info.transfer_enable > 0, "info transfer_enable");

    let sub = auth.fetch_subscribe().await.expect("getSubscribe");
    assert_eq!(sub.email, email, "subscribe email must equal login email");
    assert!(
        sub.subscribe_url.starts_with("http"),
        "subscribe_url scheme"
    );
    assert!(!sub.subscribe_url.is_empty(), "subscribe_url empty");
    assert!(
        sub.account.transfer_enable > 0,
        "subscribe account transfer_enable"
    );

    auth.logout().await.expect("logout");
    assert!(
        !auth.is_authenticated().await,
        "still authenticated after logout"
    );

    eprintln!(
        "[real] login/info/getSubscribe OK: masked={} plan={:?} transfer_enable={} alive_ip={} reset_day={:?}",
        account.email_masked,
        account.plan_name,
        account.transfer_enable,
        account.alive_ip,
        account.reset_day,
    );
}

/// 序 5：故意错密码 1 次→BadCredentials（或已超限 Locked），不重试。
#[tokio::test]
#[ignore = "real-machine: wrong-password probe (single attempt)"]
async fn real_wrong_password_classifies() {
    let Some((email, _password)) = creds() else {
        eprintln!("[real] skipped: MCLOUD_TEST_EMAIL not set");
        return;
    };
    let auth = AuthService::new().expect("auth service");
    let err = auth
        .login_silent(&email, "wrong-password-probe-xyz")
        .await
        .expect_err("wrong password must fail");
    let category = err.panel_category();
    assert!(
        matches!(
            category,
            Some(PanelErrorCategory::BadCredentials) | Some(PanelErrorCategory::Locked)
        ),
        "unexpected error category: {category:?}",
    );
    eprintln!("[real] wrong-password classification OK: {category:?}");
}
