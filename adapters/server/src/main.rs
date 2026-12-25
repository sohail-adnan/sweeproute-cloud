use std::{collections::HashMap, env, sync::Arc};

use sweeproute_api_http::{build_router, AppState};
use sweeproute_core::PolicySigner;
use sweeproute_db_postgres::PgStore;
use sweeproute_evm::signer::LocalSecp256k1Signer;
use tracing::{info, warn};

const DEFAULT_INIT_CODE_HASH: &str =
    "0xe36f04ca5250ef9eccb0265ec3cc53c7d73fa215fb5f42790704b23cce5067de";

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sweeproute_cloud_server=info,tower_http=info".into()),
        )
        .init();

    let db = match env_non_empty("DATABASE_URL") {
        Some(url) => match PgStore::connect(&url, 10).await {
            Ok(store) => {
                if let Err(e) = store.run_migrations().await {
                    warn!("migration warning: {e}");
                }
                info!("connected to PostgreSQL");
                Some(store)
            }
            Err(e) => {
                warn!("PostgreSQL unavailable at startup ({e}); running stateless");
                None
            }
        },
        None => {
            warn!("DATABASE_URL not set; running stateless public endpoints only");
            None
        }
    };

    let (signer, signer_address): (Option<Arc<dyn PolicySigner + Send + Sync>>, Option<String>) =
        match env_non_empty("POLICY_SIGNER_KEY") {
            Some(key) => {
                let local = LocalSecp256k1Signer::from_hex_key(&key)
                    .expect("invalid POLICY_SIGNER_KEY hex");
                let addr = local.address_eip55();
                info!(signer = %addr, "loaded EIP-712 policy signer");
                (Some(Arc::new(local)), Some(addr))
            }
            None => (None, None),
        };

    let mut factories = HashMap::new();
    for (chain_id, var) in [
        (8453u64, "BASE_FACTORY"),
        (84532u64, "BASE_SEPOLIA_FACTORY"),
        (56u64, "BSC_FACTORY"),
        (97u64, "BSC_TESTNET_FACTORY"),
    ] {
        if let Some(addr) = env_non_empty(var) {
            if !addr.chars().all(|c| c == '0' || c == 'x' || c == 'X') {
                factories.insert(chain_id, addr);
            }
        }
    }

    let state = Arc::new(AppState {
        db,
        signer,
        signer_address,
        admin_token: env_non_empty("ADMIN_API_TOKEN"),
        init_code_hash: env_non_empty("INIT_CODE_HASH")
            .unwrap_or_else(|| DEFAULT_INIT_CODE_HASH.to_string()),
        factories,
    });

    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind TCP port");
    info!(%addr, "sweeproute-cloud-server listening");

    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server error");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("graceful shutdown initiated");
}
