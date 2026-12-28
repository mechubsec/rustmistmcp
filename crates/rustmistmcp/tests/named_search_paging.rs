//! Paging the named search tools: a real tool call, the real HTTP client, and a
//! mock Mist API that records what reaches it.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use rmcp::{RoleClient, ServiceExt, model::CallToolRequestParams, service::RunningService};
use rustmistmcp::MistHandler;
use rustmistmcp_core::{
    CallPriority, HttpMistClient, MistClient, MistCursor, MistError, MistRequest, MistResponse,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ORG: &str = "11111111-1111-1111-1111-111111111111";
const OTHER_ORG: &str = "44444444-4444-4444-4444-444444444444";
const SITE: &str = "22222222-2222-2222-2222-222222222222";
const NEXT_VALUE: &str = r#"[123, "abc"]"#;

type Seen = Arc<Mutex<Vec<String>>>;

/// TLS mock (`mecmcp-http` refuses plain HTTP; same setup as core's
/// `pagination_contract.rs`) that records each request target and answers with
/// one `next` URL carrying [`NEXT_VALUE`]. Returns its port and certificate.
async fn mock_mist(seen: Seen) -> (u16, String) {
    let key_pair = rcgen::KeyPair::generate().expect("key pair");
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("certificate params")
        .self_signed(&key_pair)
        .expect("certificate");
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()).into();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)
        .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock API");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(stream).await else {
                continue;
            };
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(tls.read_u8().await.expect("request head"));
            }
            let head = String::from_utf8_lossy(&head);
            let target = head.split_whitespace().nth(1).expect("target").to_owned();
            let path = target.split('?').next().expect("path");
            let next = format!("{path}?search_after=%5B123%2C+%22abc%22%5D");
            let body = json!({"results": [], "next": next}).to_string();
            seen.lock().expect("seen").push(target);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    (port, certificate.pem())
}

/// The real HTTP client, aimed at the mock. The handler only accepts a real
/// Mist origin, so the response cursor is re-stamped with that origin.
struct MockOrigin(HttpMistClient);

#[async_trait]
impl MistClient for MockOrigin {
    async fn execute_as(
        &self,
        request: MistRequest,
        priority: CallPriority,
    ) -> Result<MistResponse, MistError> {
        let mut response = self.0.execute_as(request, priority).await?;
        if let Some(cursor) = response.cursor.take() {
            let origin = url::Url::parse("https://api.mist.com/").expect("origin");
            response.cursor = Some(MistCursor::new(
                cursor.operation_id().to_owned(),
                &origin,
                cursor.mode(),
                cursor.value().to_owned(),
            )?);
        }
        Ok(response)
    }
}

async fn start() -> (RunningService<RoleClient, ()>, Seen) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let seen = Seen::default();
    let (port, certificate) = mock_mist(seen.clone()).await;
    let catalog = Arc::new(rustmistmcp_core::Catalog::embedded().expect("catalog"));
    let http = Arc::new(MockOrigin(HttpMistClient::from_test_parts_with_roots(
        url::Url::parse(&format!("https://localhost:{port}/")).expect("URL"),
        "test-token".to_owned(),
        catalog,
        1024 * 1024,
        vec![certificate],
    )));
    let handler = MistHandler::with_client(
        "https://api.mist.com/",
        vec![ORG.to_owned(), OTHER_ORG.to_owned()],
        BTreeMap::from([(SITE.to_owned(), ORG.to_owned())]),
        http,
    )
    .expect("handler");
    let (server_transport, client_transport) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let server = handler.serve(server_transport).await.expect("server");
        let _ = server.waiting().await;
    });
    let client = ().serve(client_transport).await.expect("client");
    (client, seen)
}

/// Call a tool; `Ok` is the reply envelope, `Err` the refusal text.
async fn call(
    client: &RunningService<RoleClient, ()>,
    tool: &'static str,
    arguments: Value,
) -> Result<Value, String> {
    let result = client
        .call_tool(
            CallToolRequestParams::new(tool)
                .with_arguments(serde_json::from_value(arguments).expect("arguments")),
        )
        .await
        .expect("tool call");
    let text = result.content[0].as_text().expect("text").text.clone();
    if result.is_error == Some(true) {
        return Err(text);
    }
    Ok(serde_json::from_str(&text).expect("envelope"))
}

fn with(arguments: &Value, key: &str, value: &str) -> Value {
    let mut arguments = arguments.clone();
    arguments[key] = value.into();
    arguments
}

async fn first_cursor(
    client: &RunningService<RoleClient, ()>,
    tool: &'static str,
    arguments: &Value,
) -> String {
    let reply = call(client, tool, arguments.clone()).await.expect("page 1");
    reply["next_cursor"]
        .as_str()
        .expect("next_cursor")
        .to_owned()
}

fn sent_query(seen: &Seen) -> BTreeMap<String, String> {
    let seen = seen.lock().expect("seen");
    let target = seen.last().expect("a request reached the mock");
    url::Url::parse(&format!("https://mock{target}"))
        .expect("URL")
        .query_pairs()
        .into_owned()
        .collect()
}

fn request_count(seen: &Seen) -> usize {
    seen.lock().expect("seen").len()
}

#[tokio::test]
async fn every_named_search_tool_accepts_its_own_next_cursor() {
    let (client, seen) = start().await;
    let cases = [
        ("list_mist_wan_edges", json!({"org_id": ORG})),
        ("list_mist_wan_edges", json!({"site_id": SITE})),
        ("search_mist_alarms", json!({"org_id": ORG})),
        ("search_mist_bgp_peers", json!({"site_id": SITE})),
        ("search_mist_clients", json!({"site_id": SITE})),
        (
            "search_mist_device_events",
            json!({"org_id": ORG, "duration": "7d", "limit": 2}),
        ),
        ("search_mist_events", json!({"site_id": SITE})),
        ("search_mist_inventory", json!({"org_id": ORG})),
        ("search_mist_peer_paths", json!({"org_id": ORG})),
        ("search_mist_service_path_events", json!({"site_id": SITE})),
        ("search_mist_tunnels", json!({"org_id": ORG})),
    ];
    for (tool, arguments) in cases {
        let cursor = first_cursor(&client, tool, &arguments).await;
        let mut expected = sent_query(&seen);
        expected.insert("search_after".to_owned(), NEXT_VALUE.to_owned());

        call(&client, tool, with(&arguments, "search_after", &cursor))
            .await
            .unwrap_or_else(|error| panic!("{tool} page 2: {error}"));
        assert_eq!(sent_query(&seen), expected, "{tool}");
    }
}

#[tokio::test]
async fn the_cursor_carries_filters_the_caller_leaves_out() {
    let (client, seen) = start().await;
    let arguments = json!({"org_id": ORG, "duration": "7d", "limit": 2});
    let cursor = first_cursor(&client, "search_mist_device_events", &arguments).await;

    call(
        &client,
        "search_mist_device_events",
        json!({"org_id": ORG, "search_after": cursor}),
    )
    .await
    .expect("page 2");
    let query = sent_query(&seen);
    assert_eq!(query["duration"], "7d");
    assert_eq!(query["limit"], "2");
}

#[tokio::test]
async fn a_cursor_from_elsewhere_is_refused_before_mist_is_called() {
    let (client, seen) = start().await;
    let events = json!({"org_id": ORG, "duration": "7d"});
    let cursor = first_cursor(&client, "search_mist_device_events", &events).await;
    let sent = request_count(&seen);

    for (tool, arguments, reason) in [
        (
            "search_mist_alarms",
            json!({"org_id": ORG}),
            "cursor operation does not match",
        ),
        (
            "search_mist_device_events",
            json!({"org_id": OTHER_ORG}),
            "different organization or site",
        ),
        (
            "search_mist_device_events",
            json!({"site_id": SITE}),
            "cursor operation does not match",
        ),
        (
            "search_mist_device_events",
            json!({"org_id": ORG, "duration": "1d"}),
            "`duration` differs",
        ),
    ] {
        let error = call(&client, tool, with(&arguments, "search_after", &cursor))
            .await
            .expect_err(reason);
        assert!(error.contains(reason), "{tool}: {error}");
    }
    assert_eq!(request_count(&seen), sent);
}

#[tokio::test]
async fn an_unfiltered_cursor_cannot_widen_the_wan_edge_list() {
    let (client, seen) = start().await;
    let reply = call(
        &client,
        "invoke_mist_read",
        json!({"operation_id": "searchOrgDevices", "path": {"org_id": ORG}}),
    )
    .await
    .expect("page 1");
    let cursor = reply["next_cursor"].as_str().expect("next_cursor");
    let sent = request_count(&seen);

    let error = call(
        &client,
        "list_mist_wan_edges",
        json!({"org_id": ORG, "search_after": cursor}),
    )
    .await
    .expect_err("cursor without type=gateway");
    assert!(error.contains("`type` differs"), "{error}");
    assert_eq!(request_count(&seen), sent);
}

#[tokio::test]
async fn garbage_is_refused_where_the_value_is_known_to_be_an_array() {
    let (client, seen) = start().await;
    for (tool, value) in [
        ("search_mist_alarms", "not-a-cursor"),
        ("search_mist_alarms", "[truncated"),
        ("search_mist_device_events", "not-a-cursor"),
        ("search_mist_device_events", ""),
        // A truncated or corrupted next_cursor is refused by every tool.
        ("search_mist_inventory", "7b226f70657261"),
    ] {
        let error = call(&client, tool, json!({"org_id": ORG, "search_after": value}))
            .await
            .expect_err(value);
        assert!(
            error.contains("next_cursor") && error.contains("data.next"),
            "{tool} {value:?}: {error}"
        );
    }
    assert_eq!(request_count(&seen), 0);
}

#[tokio::test]
async fn raw_mist_values_are_still_sent_as_given() {
    let (client, seen) = start().await;
    for (tool, value) in [
        ("search_mist_alarms", NEXT_VALUE),
        ("search_mist_device_events", NEXT_VALUE),
        // No proof of the form for this operation, so anything else passes.
        ("search_mist_inventory", "some-other-form"),
    ] {
        call(&client, tool, json!({"org_id": ORG, "search_after": value}))
            .await
            .unwrap_or_else(|error| panic!("{tool}: {error}"));
        assert_eq!(sent_query(&seen)["search_after"], value, "{tool}");
    }
}
