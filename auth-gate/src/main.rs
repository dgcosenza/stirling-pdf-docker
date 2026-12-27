use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::Arc;
use stirling_auth_gate::config::GateConfig;
use stirling_auth_gate::crypto::hash_password_argon2id;
use stirling_auth_gate::{AppState, build_router};
use tokio::net::TcpListener;
use tokio::signal;
use zeroize::Zeroize;

fn run_hash_password_cli() -> i32 {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("stirling-auth-gate: failed to read password from stdin: {err}");
        return 1;
    }
    let trimmed = input.trim_end_matches(&['\r', '\n'][..]).to_string();
    input.zeroize();

    let mut pw = trimmed;
    let res = hash_password_argon2id(&pw);
    pw.zeroize();

    match res {
        Ok(hash) => {
            println!("{hash}");
            0
        }
        Err(err) => {
            eprintln!("stirling-auth-gate: {err}");
            1
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) = signal::unix::signal(signal::unix::SignalKind::terminate()) {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--hash-password") {
        std::process::exit(run_hash_password_cli());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("stirling-auth-gate {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "stirling-auth-gate {}\n\nUsage:\n  stirling-auth-gate                  Run the reverse-proxy authentication gate\n  stirling-auth-gate --hash-password  Read a password from stdin and output an RFC 9106 Argon2id hash\n  stirling-auth-gate --check-config   Validate configuration and exit\n  stirling-auth-gate --version        Print version",
            env!("CARGO_PKG_VERSION")
        );
        return;
    }

    let config = match GateConfig::from_env() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("stirling-auth-gate: configuration error: {err}");
            std::process::exit(1);
        }
    };

    if args.iter().any(|a| a == "--check-config") {
        eprintln!("stirling-auth-gate: configuration valid");
        return;
    }

    let listen_addr = config.listen_addr;
    let upstream_display = config.upstream_url.to_string();
    let user_mode = if config.username.is_some() {
        "username+password"
    } else {
        "password-only"
    };
    let trust_proxy = config.trust_proxy;
    let db_display = config.state_db_path.display().to_string();

    let state = match AppState::from_config(config) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("stirling-auth-gate: failed to initialize state database: {err}");
            std::process::exit(1);
        }
    };

    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("stirling-auth-gate: failed to bind {listen_addr}: {err}");
            std::process::exit(1);
        }
    };

    eprintln!(
        "stirling-auth-gate v{}: listening on http://{listen_addr} -> {upstream_display} (mode={user_mode}, trust_proxy={trust_proxy}, db={db_display})",
        env!("CARGO_PKG_VERSION")
    );

    let app = build_router(state);
    let serve_result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    if let Err(err) = serve_result {
        eprintln!("stirling-auth-gate: server error: {err}");
        std::process::exit(1);
    }
}
