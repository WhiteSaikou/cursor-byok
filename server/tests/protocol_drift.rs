#[path = "support/fake_provider.rs"]
mod fake_provider;
#[path = "support/fixtures.rs"]
mod fixtures;

use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
};
use cursor_server::{
    control,
    cursor::protocol::drift::ProtocolDriftTracker,
    network::NetworkClients,
    plugin::{PluginRegistry, PluginRuntime},
};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn setup() -> (axum::Router, Arc<ProtocolDriftTracker>, tempfile::TempDir) {
    let (directory, store) = fixtures::temp_store().await;
    let runtime = PluginRuntime::managed().unwrap();
    let plugins = PluginRegistry::managed(store.clone(), runtime.clone(), "0.1.0".into()).unwrap();
    let provider = fake_provider::FakeProvider::default();
    let drift = Arc::new(ProtocolDriftTracker::new());
    let control = control::ControlService::new(
        store.clone(),
        Arc::new(provider),
        runtime,
        plugins,
        NetworkClients::new(store),
        "0.1.0".into(),
        cursor_server::cursor::services::OfficialCatalog::new(),
        drift.clone(),
    )
    .unwrap();
    (control::api_router(control), drift, directory)
}

async fn send(router: axum::Router, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let response = router
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let json = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}))
    };
    (status, json)
}

#[tokio::test]
async fn snapshot_counts_fail_open_then_ack_and_clear() {
    let (router, drift, _directory) = setup().await;
    let (status, body) = send(
        router.clone(),
        "GET",
        "/__byok-api__/api/protocol-drift",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["fail_open_count"], 0);

    drift.record_fail_open(
        "run_request_prost_decode",
        "/aiserver.v1.BidiService/BidiAppend",
        &"TLV sniffer failing open",
        Some("req-1"),
    );
    let (status, body) = send(
        router.clone(),
        "GET",
        "/__byok-api__/api/protocol-drift",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "fail_open");
    assert_eq!(body["unread"], true);
    assert!(body["fail_open_count"].as_u64().unwrap() >= 1);

    let (status, body) = send(
        router.clone(),
        "POST",
        "/__byok-api__/api/protocol-drift/ack",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["unread"], false);
    assert!(body["fail_open_count"].as_u64().unwrap() >= 1);

    let (status, body) = send(
        router,
        "POST",
        "/__byok-api__/api/protocol-drift/clear",
        json!({"keep_inspect": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["fail_open_count"], 0);
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn inspect_ok_drift_and_unavailable_samples() {
    let (router, _drift, _directory) = setup().await;
    let ok_root = write_fixture(
        r#"
typeName:"agent.v1.AgentService",methods:{runSSE:{name:"RunSSE"},getUsableModels:{name:"GetUsableModels"}}
typeName:"aiserver.v1.BidiService",methods:{bidiAppend:{name:"BidiAppend"}}
typeName:"aiserver.v1.AiService",methods:{availableModels:{name:"AvailableModels"},getUsableModels:{name:"GetUsableModels"}}
typeName:"aiserver.v1.InferenceService",methods:{runInferenceSSE:{name:"RunInferenceSSE"}}
$(){return["BidiAppendRequest|1 data 9|2 request_id #0|3 append_seqno 3|4 data_binary 12"]}
$(){return["RunInferenceClientMessage|1 run_request #0 message|4 finish_run #3 message"]}
$(){return["RunInferenceServerMessage|2 run_ready #1 message"]}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|14 accepts_subagent_model_resolution 8|17 config_fingerprint 12"]}
$(){return["RunInferencePromptModelMetadata|49 subagent_model_config #4?"]}
$(){return["RunInferenceRunRequest|1 conversation_id 9|3 requested_model #0"]}
"#,
    );
    let (status, body) = send(
        router.clone(),
        "POST",
        "/__byok-api__/api/protocol-drift/inspect",
        json!({"root": ok_root.path().display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["inspect"]["status"], "ok");
    assert_eq!(body["inspect"]["client"]["version"], "3.32.4");

    let drift_root = write_fixture(
        r#"
typeName:"agent.v1.AgentService",methods:{runSSE:{name:"RunSSE"}}
$(){return["RunInferenceRunReady|4 prompt_model_metadata #1|18 config_fingerprint 12"]}
"#,
    );
    let (status, body) = send(
        router.clone(),
        "POST",
        "/__byok-api__/api/protocol-drift/inspect",
        json!({"root": drift_root.path().display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "inspect_drift");
    assert_eq!(body["inspect"]["status"], "drift");
    assert!(body["inspect"]["rpc"]["missing"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "aiserver.v1.BidiService/BidiAppend"));

    let missing = tempfile::tempdir().unwrap();
    let (status, body) = send(
        router.clone(),
        "POST",
        "/__byok-api__/api/protocol-drift/inspect",
        json!({"root": missing.path().display().to_string()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["inspect"]["status"], "unavailable");
    assert!(body["inspect"]["repair_command"]
        .as_str()
        .unwrap_or_default()
        .contains(".cursor-server"));

    let (status, body) = send(
        router,
        "POST",
        "/__byok-api__/api/protocol-drift/inspect",
        json!({
            "report": {
                "status": "ok",
                "client": null,
                "bundles": ["external.json"],
                "compared_at_ms": 1,
                "rpc": { "missing": [], "added": [], "unchanged": 0 },
                "fields": { "changed": [], "missing": [], "added": [] },
                "repair_command": null
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["inspect"]["status"], "ok");
    assert_eq!(body["inspect"]["bundles"][0], "external.json");
}

fn write_fixture(source: &str) -> tempfile::TempDir {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let commit = dir.path().join("bin/linux-legacy-x64/0925c4b8fixture");
    let bundle = commit.join("extensions/cursor-always-local/dist");
    fs::create_dir_all(&bundle).unwrap();
    fs::write(
        commit.join("product.json"),
        r#"{"version":"3.32.4","commit":"0925c4b8fixture"}"#,
    )
    .unwrap();
    fs::write(bundle.join("main.js"), source).unwrap();
    dir
}
