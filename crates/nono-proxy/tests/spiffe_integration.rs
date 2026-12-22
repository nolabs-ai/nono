//! SPIFFE/SPIRE proxy integration tests.
//!
//! Fail-closed tests run everywhere (no SPIRE needed).
//! Live tests run only when SPIRE_AGENT_SOCKET is set — the CI job sets it.
#![allow(clippy::unwrap_used)]

use nono_proxy::config::{ProxyConfig, RouteConfig, SpiffeAuthConfig};
use nono_proxy::oauth2::SpiffeAssertionTokenCache;
use nono_proxy::server;
use nono_proxy::spiffe::SpiffeJwtSource;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn make_jwt_route(socket: &str) -> RouteConfig {
    RouteConfig {
        redeem_phantoms: Vec::new(),
        prefix: "testapi".to_string(),
        upstream: "http://127.0.0.1:1".to_string(),
        credential_key: None,
        inject_mode: nono_proxy::config::InjectMode::Header,
        inject_header: "Authorization".to_string(),
        credential_format: None,
        path_pattern: None,
        path_replacement: None,
        query_param_name: None,
        proxy: None,
        env_var: None,
        phantom_format: None,
        endpoint_rules: vec![],
        endpoint_policy: None,
        tls_ca: None,
        tls_client_cert: None,
        tls_client_key: None,
        oauth2: None,
        aws_auth: None,
        spiffe: Some(SpiffeAuthConfig::Jwt {
            workload_api_socket: socket.to_string(),
            audience: vec!["test-audience".to_string()],
            inject_header: "Authorization".to_string(),
            credential_format: None,
            svid_hint: None,
        }),
        upgrades: vec![],
        rate_limit: None,
    }
}

/// Returns the SPIRE agent socket path, or `None` if `SPIRE_AGENT_SOCKET` is unset.
fn live_socket() -> Option<String> {
    std::env::var("SPIRE_AGENT_SOCKET").ok()
}

fn live_audience() -> Vec<String> {
    let td = std::env::var("SPIRE_TRUST_DOMAIN").unwrap_or_else(|_| "test.nono".to_string());
    vec![format!("spiffe://{td}")]
}

/// TLS connector for token exchanges. The tests below use a plain-HTTP
/// loopback token endpoint, so it is never used for a handshake.
fn tls_connector() -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// Loopback token endpoint that answers `count` requests with a token that
/// expires immediately (so every use refreshes) and returns their bodies.
async fn spawn_recording_token_endpoint(
    count: usize,
) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut bodies = Vec::with_capacity(count);
        for _ in 0..count {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    content_length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).await.unwrap();
            bodies.push(String::from_utf8(body).unwrap());
            let json = r#"{"access_token":"greendale-token","expires_in":0}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            reader
                .get_mut()
                .write_all(response.as_bytes())
                .await
                .unwrap();
            reader.get_mut().shutdown().await.unwrap();
        }
        bodies
    });
    (format!("http://{addr}/oauth/2/token"), server)
}

fn live_expected_spiffe_id() -> String {
    std::env::var("SPIRE_WORKLOAD_SPIFFE_ID")
        .unwrap_or_else(|_| "spiffe://test.nono/nono-proxy".to_string())
}

// ─── Fail-closed tests (no SPIRE needed) ────────────────────────────────────

#[tokio::test]
async fn test_spiffe_jwt_fails_closed_on_missing_socket() {
    let route = make_jwt_route("/tmp/nono-test-nonexistent-spire-socket.sock");
    let result = server::start(ProxyConfig {
        routes: vec![route],
        ..ProxyConfig::default()
    })
    .await;
    let err = result.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(
        err.contains("SPIFFE") || err.contains("spiffe") || err.contains("socket"),
        "unexpected error: {}",
        err
    );
}

// ─── Live tests (require SPIRE_AGENT_SOCKET) ────────────────────────────────

#[tokio::test]
async fn test_spiffe_jwt_live_fetch() {
    let socket = match live_socket() {
        Some(s) => s,
        None => return,
    };
    let audience = live_audience();
    let expected_id = live_expected_spiffe_id();

    let src = SpiffeJwtSource::connect(
        &socket,
        audience.clone(),
        "Authorization".to_string(),
        None,
        None,
    )
    .await
    .expect("should connect to live SPIRE agent");

    let (token, spiffe_id) = src
        .fetch_token(&audience)
        .await
        .expect("should fetch JWT-SVID from live agent");

    let parts: Vec<&str> = token.as_str().split('.').collect();
    assert_eq!(parts.len(), 3, "JWT-SVID should have three parts");
    assert!(!parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty());

    assert_eq!(
        spiffe_id, expected_id,
        "workload SPIFFE ID should match the registered entry"
    );
}

#[tokio::test]
async fn test_spiffe_jwt_live_delegation_none_on_plain_svid() {
    let socket = match live_socket() {
        Some(s) => s,
        None => return,
    };
    let audience = live_audience();

    let src = SpiffeJwtSource::connect(
        &socket,
        audience.clone(),
        "Authorization".to_string(),
        None,
        None,
    )
    .await
    .expect("should connect to live SPIRE agent");

    let (token, _) = src
        .fetch_token(&audience)
        .await
        .expect("should fetch JWT-SVID");

    // A plain SPIRE JWT-SVID has no `act` claim, so delegation must be None.
    let delegation = nono_proxy::spiffe::delegation_from_jwt(token.as_str());
    assert!(
        delegation.is_none(),
        "plain SPIRE JWT-SVID should not have delegation context"
    );
}

#[tokio::test]
async fn test_spiffe_jwt_live_proxy_startup() {
    let socket = match live_socket() {
        Some(s) => s,
        None => return,
    };
    let audience = live_audience();

    let route = RouteConfig {
        redeem_phantoms: Vec::new(),
        prefix: "testapi".to_string(),
        upstream: "http://127.0.0.1:1".to_string(),
        credential_key: None,
        inject_mode: nono_proxy::config::InjectMode::Header,
        inject_header: "Authorization".to_string(),
        credential_format: None,
        path_pattern: None,
        path_replacement: None,
        query_param_name: None,
        proxy: None,
        env_var: None,
        phantom_format: None,
        endpoint_rules: vec![],
        endpoint_policy: None,
        tls_ca: None,
        tls_client_cert: None,
        tls_client_key: None,
        oauth2: None,
        aws_auth: None,
        spiffe: Some(SpiffeAuthConfig::Jwt {
            workload_api_socket: socket,
            audience,
            inject_header: "Authorization".to_string(),
            credential_format: None,
            svid_hint: None,
        }),
        upgrades: vec![],
        rate_limit: None,
    };
    let result = server::start(ProxyConfig {
        routes: vec![route],
        ..ProxyConfig::default()
    })
    .await;
    assert!(
        result.is_ok(),
        "proxy should start with a live SPIRE agent: {:?}",
        result.err()
    );
}

#[tokio::test]
async fn test_spiffe_assertion_sends_resource_on_initial_and_refresh() {
    let socket = match live_socket() {
        Some(s) => s,
        None => return,
    };
    let audience = live_audience();
    let src = SpiffeJwtSource::connect(
        &socket,
        audience.clone(),
        "Authorization".to_string(),
        None,
        None,
    )
    .await
    .expect("should connect to live SPIRE agent");

    let (token_url, server) = spawn_recording_token_endpoint(2).await;
    let cache = SpiffeAssertionTokenCache::new(
        token_url,
        Arc::new(src),
        audience,
        String::new(),
        Some("urn:greendale:human-being-api".to_string()),
        Vec::new(),
        tls_connector(),
    )
    .await
    .expect("initial jwt-bearer exchange");
    // The token expires immediately, so this is a real refresh exchange.
    cache.get_or_refresh().await.expect("refresh exchange");

    let bodies = tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("token endpoint should see two requests")
        .unwrap();
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert!(
            body.starts_with("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"),
            "{body}"
        );
        assert!(
            body.ends_with("&resource=urn%3Agreendale%3Ahuman-being-api"),
            "{body}"
        );
    }
}
