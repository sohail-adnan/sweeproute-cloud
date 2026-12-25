use std::{collections::HashMap, env, sync::Arc};

use sweeproute_api_http::{build_router, AppState};
use sweeproute_core::{SUPPORTED_CHAINS, VERIFIED_INIT_CODE_HASH};
use sweeproute_db_postgres::PgStore;
use tracing::info;

fn env_req(key: &str) -> String {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("FATAL: required env var {key} is missing (fail-closed)"))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "sweeproute_cloud_server=info,tower_http=info".into()),
        )
        .init();

    // Fail closed if DATABASE_URL or auth tokens are missing.
    let db_url = env_req("DATABASE_URL");
    let admin_token = env_req("ADMIN_API_TOKEN");
    let api_env = env::var("API_AUTH_TOKEN").ok();
    let api_token = sweeproute_core::payment_plane::resolve_api_token(api_env.as_deref(), &admin_token)
        .unwrap_or_else(|e| panic!("FATAL: {e}"));

    let db = PgStore::connect(&db_url, 10)
        .await
        .expect("FATAL: cannot connect to PostgreSQL (fail-closed)");
    db.run_migrations()
        .await
        .expect("FATAL: database migration failed");

    let mut factories = HashMap::new();
    let mut pinned_tokens = HashMap::new();
    for chain in SUPPORTED_CHAINS {
        if let Ok(addr) = env::var(chain.factory_env_var) {
            let trimmed = addr.trim();
            if !trimmed.is_empty() && !trimmed.chars().all(|c| c == '0' || c == 'x' || c == 'X') {
                factories.insert(chain.chain_id, trimmed.to_string());
            }
        }
        if !chain.token_address.is_empty() {
            pinned_tokens.insert(chain.chain_id, (chain.token_address.to_string(), chain.token_decimals));
        } else if chain.chain_id == 97 {
            if let Ok(addr) = env::var("BSC_TESTNET_USDT") {
                if !addr.trim().is_empty() {
                    pinned_tokens.insert(97, (addr.trim().to_string(), 18));
                }
            }
        }
    }

    let state = Arc::new(AppState {
        db,
        admin_token,
        api_token,
        allowed_origin: env::var("ALLOWED_ORIGIN").ok().filter(|s| !s.trim().is_empty()),
        init_code_hash: VERIFIED_INIT_CODE_HASH.to_string(),
        factories,
        pinned_tokens,
        rate_limiter: Arc::new(std::sync::Mutex::new(sweeproute_core::payment_plane::RateLimiter::new(120, 60))),
    });

    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind TCP port");
    info!(%addr, "sweeproute-cloud-server listening (zero signing keys, fail-closed)");

    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("graceful shutdown initiated");
        })
        .await
        .expect("server error");
}
