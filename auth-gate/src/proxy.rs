use crate::config::{
    GateConfig, PLAIN_COOKIE_NAME, PLAIN_MFA_COOKIE_NAME, SECURE_COOKIE_NAME,
    SECURE_MFA_COOKIE_NAME,
};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use std::net::IpAddr;
use tokio::net::TcpStream;

pub type ProxyClient = Client<HttpConnector, Body>;

pub fn build_proxy_client() -> ProxyClient {
    let mut connector = HttpConnector::new();
    connector.enforce_http(true);
    connector.set_nodelay(true);
    Client::builder(TokioExecutor::new())
        .http1_title_case_headers(false)
        .http1_preserve_header_case(false)
        .build(connector)
}

/// Strips session and pending-MFA gate cookies from `Cookie` headers so the
/// upstream Stirling-PDF backend never receives our authentication gate cookies.
pub fn strip_gate_cookies(headers: &mut HeaderMap) {
    let mut preserved: Vec<String> = Vec::new();
    for hv in headers.get_all(header::COOKIE) {
        let Ok(raw) = hv.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            let name = trimmed
                .split_once('=')
                .map(|(n, _)| n.trim())
                .unwrap_or(trimmed);
            if name == SECURE_COOKIE_NAME
                || name == PLAIN_COOKIE_NAME
                || name == SECURE_MFA_COOKIE_NAME
                || name == PLAIN_MFA_COOKIE_NAME
            {
                continue;
            }
            preserved.push(trimmed.to_string());
        }
    }
    headers.remove(header::COOKIE);
    if !preserved.is_empty()
        && let Ok(val) = HeaderValue::from_str(&preserved.join("; "))
    {
        headers.insert(header::COOKIE, val);
    }
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade_hdr = headers.contains_key(header::UPGRADE);
    if !has_upgrade_hdr {
        return false;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|val| {
            val.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
}

fn strip_hop_by_hop_headers(headers: &mut HeaderMap, preserve_upgrade: bool) {
    let mut extra_to_remove: Vec<HeaderName> = Vec::new();
    for hv in headers.get_all(header::CONNECTION) {
        if let Ok(raw) = hv.to_str() {
            for tok in raw.split(',') {
                let name = tok.trim();
                if name.is_empty() {
                    continue;
                }
                if preserve_upgrade && name.eq_ignore_ascii_case("upgrade") {
                    continue;
                }
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    extra_to_remove.push(hn);
                }
            }
        }
    }

    for hn in extra_to_remove {
        headers.remove(&hn);
    }

    for static_hop in [
        header::HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
    ] {
        headers.remove(&static_hop);
    }

    if !preserve_upgrade {
        headers.remove(header::CONNECTION);
        headers.remove(header::UPGRADE);
    }
}

fn prepare_forwarded_headers(config: &GateConfig, headers: &mut HeaderMap, peer_ip: IpAddr) {
    if !config.trust_proxy {
        headers.remove("x-forwarded-for");
        headers.remove("x-forwarded-proto");
        headers.remove("x-forwarded-host");
        headers.remove("x-real-ip");
    }

    // X-Forwarded-For
    let new_xff = match headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(existing) if config.trust_proxy => format!("{existing}, {peer_ip}"),
        _ => peer_ip.to_string(),
    };
    if let Ok(val) = HeaderValue::from_str(&new_xff) {
        headers.insert(HeaderName::from_static("x-forwarded-for"), val);
    }

    // X-Forwarded-Proto
    if !headers.contains_key("x-forwarded-proto") {
        let proto = if config.is_https(headers) {
            "https"
        } else {
            "http"
        };
        headers.insert(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static(proto),
        );
    }

    // X-Forwarded-Host
    if !headers.contains_key("x-forwarded-host")
        && let Some(host_val) = headers.get(header::HOST).cloned()
    {
        headers.insert(HeaderName::from_static("x-forwarded-host"), host_val);
    }
}

fn build_upstream_uri(config: &GateConfig, orig: &Uri) -> Option<Uri> {
    let host = config.upstream_url.host_str()?;
    let port = config.upstream_url.port_or_known_default().unwrap_or(8081);
    let path_and_query = orig.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let raw = format!("http://{host}:{port}{path_and_query}");
    raw.parse::<Uri>().ok()
}

fn bad_gateway_response() -> Response {
    let body = serde_json::to_string(&json!({
        "ok": false,
        "error": "Upstream service unavailable"
    }))
    .unwrap_or_else(|_| "{}".to_string());
    let mut res = (StatusCode::BAD_GATEWAY, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    res.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate, private"),
    );
    res
}

/// Streams HTTP/1.1 requests and responses (including large multipart PDF uploads/downloads)
/// and transparently tunnels WebSocket / HTTP `Upgrade` connections to Stirling-PDF upstream.
pub async fn proxy_to_upstream(
    client: &ProxyClient,
    config: &GateConfig,
    mut req: Request<Body>,
    peer_ip: IpAddr,
) -> Response {
    let upgrade = is_upgrade_request(req.headers());
    strip_gate_cookies(req.headers_mut());
    strip_hop_by_hop_headers(req.headers_mut(), upgrade);
    prepare_forwarded_headers(config, req.headers_mut(), peer_ip);

    if upgrade {
        return proxy_upgrade(config, req).await;
    }

    let Some(upstream_uri) = build_upstream_uri(config, req.uri()) else {
        return bad_gateway_response();
    };
    *req.uri_mut() = upstream_uri;

    match client.request(req).await {
        Ok(mut upstream_res) => {
            strip_hop_by_hop_headers(upstream_res.headers_mut(), false);
            let (parts, body) = upstream_res.into_parts();
            Response::from_parts(parts, Body::new(body))
        }
        Err(_) => bad_gateway_response(),
    }
}

async fn proxy_upgrade(config: &GateConfig, mut req: Request<Body>) -> Response {
    let Some(host) = config.upstream_url.host_str() else {
        return bad_gateway_response();
    };
    let port = config.upstream_url.port_or_known_default().unwrap_or(8081);

    let Ok(stream) = TcpStream::connect((host, port)).await else {
        return bad_gateway_response();
    };
    let _ = stream.set_nodelay(true);

    let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    else {
        return bad_gateway_response();
    };

    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let client_upgrade = hyper::upgrade::on(&mut req);

    // For direct HTTP/1.1 connection handshake, send origin-form path+query.
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let Ok(origin_uri) = path_and_query.parse::<Uri>() else {
        return bad_gateway_response();
    };
    *req.uri_mut() = origin_uri;

    let Ok(mut upstream_res) = sender.send_request(req).await else {
        return bad_gateway_response();
    };

    if upstream_res.status() == StatusCode::SWITCHING_PROTOCOLS {
        let upstream_upgrade = hyper::upgrade::on(&mut upstream_res);
        tokio::spawn(async move {
            let (Ok(upgraded_client), Ok(upgraded_upstream)) =
                tokio::join!(client_upgrade, upstream_upgrade)
            else {
                return;
            };
            let mut client_io = TokioIo::new(upgraded_client);
            let mut upstream_io = TokioIo::new(upgraded_upstream);
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
        });

        let (parts, body) = upstream_res.into_parts();
        Response::from_parts(parts, Body::new(body))
    } else {
        strip_hop_by_hop_headers(upstream_res.headers_mut(), false);
        let (parts, body) = upstream_res.into_parts();
        Response::from_parts(parts, Body::new(body))
    }
}
