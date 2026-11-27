//! Builds the top-level server router.

use std::sync::Arc;

use crate::{
    cursor::{protocol::drift::ProtocolDriftTracker, transport::TransportRegistry},
    network::NetworkClients,
    Result,
};

pub fn router(
    registry: TransportRegistry,
    clients: NetworkClients,
    official_catalog: crate::cursor::services::official_catalog::OfficialCatalog,
    drift: Arc<ProtocolDriftTracker>,
) -> Result<axum::Router> {
    super::cursor::router_with_drift(registry, clients, official_catalog, drift)
}
