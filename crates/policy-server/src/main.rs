use anyhow::{Context, Result};
use common_proto::agent_gateway_server::AgentGatewayServer;
use policy_server::{admin, directory, keys, App};
use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
#[tokio::main]
async fn main() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["init-keys", online, offline, name] => {
            keys::init(Path::new(online), Path::new(offline), name)
        }
        ["prepare-recovery", keys, bundle, manifest, artifacts] => {
            println!(
                "{}",
                policy_server::artifacts::prepare(
                    Path::new(keys),
                    Path::new(bundle),
                    Path::new(manifest),
                    Path::new(artifacts)
                )?
            );
            Ok(())
        }
        ["upgrade-keys", online, offline] => keys::upgrade(Path::new(online), Path::new(offline)),
        ["sign-revocations",offline,input,output] => keys::sign_revocations(Path::new(offline),Path::new(input),Path::new(output)),
        ["register-revocations",db,keys,file] => App::open(Path::new(db),Path::new(keys))?.register_revocations(&fs::read(file)?),
        ["serve"] => serve().await,
        _ => anyhow::bail!(
            "usage: policy-server init-keys ONLINE_DIR OFFLINE_DIR SERVER_DNS_OR_IP | upgrade-keys ONLINE_DIR OFFLINE_DIR | sign-revocations OFFLINE_DIR SET_JSON OUTPUT | register-revocations DB ONLINE_DIR SIGNED_SET | prepare-recovery KEYS BUNDLE_JSON MANIFEST_JSON ARTIFACT_DIR | serve"
        ),
    }
}
async fn serve() -> Result<()> {
    let dir = PathBuf::from(env::var("NAL_KEYS").unwrap_or_else(|_| "/etc/nal/keys".into()));
    let app = App::open(
        Path::new(&env::var("NAL_DB").unwrap_or_else(|_| "/var/lib/nal/server.sqlite".into())),
        &dir,
    )?;
    let app = match env::var("NAL_EVENT_VIEW_DAYS") {
        Ok(days) => app.with_event_view_days(days.parse()?)?,
        Err(env::VarError::NotPresent) => app,
        Err(e) => return Err(e.into()),
    };
    app.start_workers();
    let grpc: SocketAddr = env::var("NAL_GRPC_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8443".into())
        .parse()?;
    let rest: SocketAddr = env::var("NAL_ADMIN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9443".into())
        .parse()?;
    let router = admin::router(
        app.clone(),
        &env::var("NAL_ADMIN_TOKEN").context("set NAL_ADMIN_TOKEN")?,
    )?;
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(
            fs::read(dir.join("server.pem"))?,
            fs::read(dir.join("server.key"))?,
        ))
        .client_ca_root(Certificate::from_pem(fs::read(dir.join("ca.pem"))?))
        .client_auth_optional(true);
    let admin_tls = axum_server::tls_openssl::OpenSSLConfig::from_pem_file(
        dir.join("server.pem"),
        dir.join("server.key"),
    )?;
    if env::var("NAL_AD_FIXTURE").is_ok() || env::var("NAL_LDAP_URL").is_ok() {
        let a = app.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = directory::sync(&a).await {
                    eprintln!("directory sync: {e}")
                }
                tokio::time::sleep(std::time::Duration::from_secs(900)).await;
            }
        });
    }
    let gateway = Server::builder().tls_config(tls)?.add_service(
        AgentGatewayServer::new(app)
            .max_decoding_message_size(common_proto::MAX_GRPC_MESSAGE)
            .max_encoding_message_size(common_proto::MAX_GRPC_MESSAGE),
    );
    let management = axum_server::bind_openssl(rest, admin_tls);
    tokio::select! {
        result = gateway.serve(grpc) => result?,
        result = management.serve(router.into_make_service_with_connect_info::<SocketAddr>()) => result?,
    }
    Ok(())
}
