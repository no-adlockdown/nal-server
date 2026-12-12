use reqwest::{blocking::Client, Certificate, Method};
use std::{env, error::Error, fs, time::Duration};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let (method, path, policy) = match words.as_slice() {
        ["hosts"] => (Method::GET, "hosts", None),
        ["events"] => (Method::GET, "events", None),
        ["principals"] => (Method::GET, "ad/principals", None),
        ["sync-ad"] => (Method::POST, "ad/sync", None),
        ["token"] => (Method::POST, "tokens", None),
        ["validate", file] => (Method::POST, "policies/validate", Some(file)),
        ["publish", file] => (Method::POST, "policies", Some(file)),
        _ => return Err("usage: nal-admin hosts|events|principals|sync-ad|token|validate POLICY.json|publish POLICY.json".into()),
    };
    let ca = fs::read(env::var("NAL_CA")?)?;
    let client = Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(150))
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(Certificate::from_pem(&ca)?)
        .build()?;
    let base = env::var("NAL_ADMIN_URL").unwrap_or_else(|_| "https://localhost:9443".into());
    let url = format!("{}/{path}", base.trim_end_matches('/'));
    let mut req = client
        .request(method, url)
        .bearer_auth(env::var("NAL_ADMIN_TOKEN")?);
    if let Some(file) = policy {
        req = req
            .header("content-type", "application/json")
            .body(fs::read(file)?);
    }
    let res = req.send()?;
    let status = res.status();
    let body = res.text()?;
    if !status.is_success() {
        return Err(format!("{status}: {body}").into());
    }
    println!("{body}");
    Ok(())
}
