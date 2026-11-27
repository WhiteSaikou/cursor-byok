//! Control-plane protocol-drift snapshot, ack, clear, and on-demand inspect.
use axum::{extract::State, Json};
use serde::Deserialize;

use crate::{
    cursor::protocol::drift::{DriftKey, DriftSnapshot, InspectReport},
    Result,
};

use super::ControlService;

#[derive(Debug, Default, Deserialize)]
pub struct AckRequest {
    #[serde(default)]
    pub keys: Option<Vec<DriftKey>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ClearRequest {
    #[serde(default)]
    pub keep_inspect: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct InspectRequest {
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub report: Option<InspectReport>,
}

pub async fn get(State(service): State<ControlService>) -> Result<Json<DriftSnapshot>> {
    Ok(Json(service.protocol_drift_snapshot()))
}

pub async fn ack(
    State(service): State<ControlService>,
    body: Option<Json<AckRequest>>,
) -> Result<Json<DriftSnapshot>> {
    let keys = body.and_then(|Json(input)| input.keys);
    Ok(Json(service.acknowledge_protocol_drift(keys)))
}

pub async fn clear(
    State(service): State<ControlService>,
    body: Option<Json<ClearRequest>>,
) -> Result<Json<DriftSnapshot>> {
    let keep_inspect = body
        .and_then(|Json(input)| input.keep_inspect)
        .unwrap_or(true);
    Ok(Json(service.clear_protocol_drift(keep_inspect)))
}

pub async fn inspect(
    State(service): State<ControlService>,
    body: Option<Json<InspectRequest>>,
) -> Result<Json<DriftSnapshot>> {
    let input = body.map(|Json(value)| value).unwrap_or_default();
    Ok(Json(service.inspect_protocol_drift(input).await))
}
