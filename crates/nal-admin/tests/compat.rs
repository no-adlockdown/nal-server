use anyhow::Result;
use policy_server::{admin, keys, App};
use serde_json::Value;
use std::process::Command;
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t26_real_cli_commands_preserve_status_and_json() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let keydir = dir.path().join("keys");
    keys::init(&keydir, &dir.path().join("offline"), "localhost")?;
    let fixture = dir.path().join("principals.json");
    std::fs::write(&fixture, b"[]")?;
    std::env::set_var("NAL_AD_FIXTURE", fixture);
    let app = App::open(&dir.path().join("db"), &keydir)?;
    let token = "this-is-only-a-local-integration-test";
    let router = admin::router(app, token)?;
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let config = axum_server::tls_openssl::OpenSSLConfig::from_pem_file(
        keydir.join("server.pem"),
        keydir.join("server.key"),
    )?;
    let server = tokio::spawn(
        axum_server::from_tcp(listener)
            .acceptor(axum_server::tls_openssl::OpenSSLAcceptor::new(config))
            .serve(router.into_make_service_with_connect_info::<std::net::SocketAddr>()),
    );
    let policy = dir.path().join("policy.json");
    std::fs::write(
        &policy,
        r#"{"rules":[],"offline_grace_seconds":0,"travel_ttl_seconds":0}"#,
    )?;
    let run = |args: &[&str], auth: &str| -> Result<std::process::Output> {
        Ok(Command::new(env!("CARGO_BIN_EXE_nal-admin"))
            .args(args)
            .env("NAL_CA", keydir.join("ca.pem"))
            .env("NAL_ADMIN_URL", format!("https://localhost:{port}"))
            .env("NO_PROXY", "localhost")
            .env("NAL_ADMIN_TOKEN", auth)
            .output()?)
    };
    for args in [
        vec!["hosts"],
        vec!["token"],
        vec!["events"],
        vec!["sync-ad"],
        vec!["principals"],
        vec!["validate", policy.to_str().unwrap()],
        vec!["publish", policy.to_str().unwrap()],
    ] {
        let out = run(&args, token)?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let value: Value = serde_json::from_slice(&out.stdout)?;
        match args[0] {
            "hosts" | "events" | "principals" => assert_eq!(value, serde_json::json!([])),
            "validate" => assert_eq!(value["published"], false),
            "publish" => assert_eq!(value["version"], 1),
            "sync-ad" => assert_eq!(value["count"], 0),
            "token" => assert_eq!(value["ttl_seconds"], 900),
            _ => unreachable!(),
        }
    }
    assert_eq!(run(&["hosts"], "wrong")?.status.code(), Some(1));
    server.abort();
    Ok(())
}
