//! Caches official Cursor subagent model slugs per auth token.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    body::{Body, Bytes},
    http::{header, HeaderMap, HeaderValue, Request},
};
use parking_lot::Mutex;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    api::cursor::proxy::{self, CursorProxy},
    cursor::protocol::proto::inference as pb,
    store::Store,
    Error, Result,
};

pub type TokenKey = [u8; 32];

const CATALOG_TTL: Duration = Duration::from_secs(30 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_millis(2_500);
const PROBE_COOLDOWN: Duration = Duration::from_secs(30);
const STALE_PERSIST_DAYS: i64 = 30;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfficialSlug {
    pub slug: String,
    pub advertised: bool,
    pub valid: bool,
    pub blocked: bool,
    pub legacy_aliases: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LayerOrigin {
    AvailableModelsClient,
    AvailableModelsProbe,
    RunReadyHarvest,
}

#[derive(Clone, Debug)]
struct Layer {
    models: Vec<OfficialSlug>,
    fetched_at_ms: i64,
    origin: LayerOrigin,
}

#[derive(Clone, Debug, Default)]
struct TokenBucket {
    available: Option<Layer>,
    run_ready: Option<Layer>,
}

#[derive(Clone, Debug)]
struct LastAuth {
    authorization: HeaderValue,
    cookie: Option<HeaderValue>,
    connect_protocol_version: Option<HeaderValue>,
    last_available_models_body: Option<Bytes>,
}

#[derive(Default)]
struct ProbeGate {
    last_attempt: HashMap<TokenKey, Instant>,
    in_flight: HashSet<TokenKey>,
}

#[derive(Clone)]
pub struct OfficialCatalog {
    buckets: Arc<Mutex<HashMap<TokenKey, TokenBucket>>>,
    last_auth: Arc<Mutex<Option<LastAuth>>>,
    probe_gate: Arc<Mutex<ProbeGate>>,
    store: Option<Store>,
    #[cfg(test)]
    pub(crate) probe_fetch_count: Arc<AtomicUsize>,
    #[cfg(not(test))]
    probe_fetch_count: Arc<AtomicUsize>,
}

impl OfficialCatalog {
    pub fn new() -> Self {
        Self::with_store(None)
    }

    fn with_store(store: Option<Store>) -> Self {
        Self {
            buckets: Arc::new(Mutex::new(HashMap::new())),
            last_auth: Arc::new(Mutex::new(None)),
            probe_gate: Arc::new(Mutex::new(ProbeGate::default())),
            store,
            probe_fetch_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub async fn load(store: Store) -> Result<Self> {
        let catalog = Self::with_store(Some(store.clone()));
        let cutoff = now_ms() - STALE_PERSIST_DAYS * 24 * 60 * 60 * 1_000;
        let _ = store.delete_official_catalog_stale(cutoff).await?;
        for row in store.load_official_catalog_layers().await? {
            let mut guard = catalog.buckets.lock();
            let bucket = guard.entry(row.token_key).or_default();
            let layer = Layer {
                models: row.models,
                fetched_at_ms: row.fetched_at_ms,
                origin: row.origin,
            };
            match row.layer.as_str() {
                "available_models" => bucket.available = Some(layer),
                "run_ready" => bucket.run_ready = Some(layer),
                _ => {}
            }
        }
        Ok(catalog)
    }

    pub fn token_key(headers: &HeaderMap) -> TokenKey {
        let Some(value) = headers.get(header::AUTHORIZATION) else {
            return [0; 32];
        };
        token_key_bytes(value.as_bytes())
    }

    pub fn token_key_from_auth(header: Option<&axum::http::HeaderValue>) -> TokenKey {
        match header {
            Some(value) => token_key_bytes(value.as_bytes()),
            None => [0; 32],
        }
    }

    pub fn capture_last_auth(&self, headers: &HeaderMap, request_body: Option<Bytes>) {
        let Some(authorization) = headers.get(header::AUTHORIZATION).cloned() else {
            return;
        };
        if authorization.as_bytes().is_empty() {
            return;
        }
        static CONNECT_PROTOCOL_VERSION: axum::http::HeaderName =
            axum::http::HeaderName::from_static("connect-protocol-version");
        let captured = LastAuth {
            authorization,
            cookie: headers.get(header::COOKIE).cloned(),
            connect_protocol_version: headers.get(&CONNECT_PROTOCOL_VERSION).cloned(),
            last_available_models_body: request_body,
        };
        *self.last_auth.lock() = Some(captured);
    }

    pub fn last_auth_headers(&self) -> Option<HeaderMap> {
        let guard = self.last_auth.lock();
        let auth = guard.as_ref()?;
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, auth.authorization.clone());
        if let Some(cookie) = &auth.cookie {
            headers.insert(header::COOKIE, cookie.clone());
        }
        if let Some(version) = &auth.connect_protocol_version {
            static CONNECT_PROTOCOL_VERSION: axum::http::HeaderName =
                axum::http::HeaderName::from_static("connect-protocol-version");
            headers.insert(CONNECT_PROTOCOL_VERSION.clone(), version.clone());
        }
        Some(headers)
    }

    pub fn get(&self, token: TokenKey, byok_hashes: &HashSet<String>) -> Vec<OfficialSlug> {
        merge_layers(self.buckets.lock().get(&token), byok_hashes)
    }

    pub fn slug_set(&self, token: TokenKey, byok_hashes: &HashSet<String>) -> HashSet<String> {
        self.get(token, byok_hashes)
            .into_iter()
            .flat_map(|model| std::iter::once(model.slug).chain(model.legacy_aliases.clone()))
            .collect()
    }

    pub fn is_official_slug(
        &self,
        token: TokenKey,
        slug: &str,
        byok_hashes: &HashSet<String>,
    ) -> bool {
        if slug.is_empty() {
            return false;
        }
        self.get(token, byok_hashes).iter().any(|model| {
            model.slug == slug || model.legacy_aliases.iter().any(|alias| alias == slug)
        })
    }

    pub fn remember_available_models(
        &self,
        token: TokenKey,
        models: Vec<OfficialSlug>,
        origin: LayerOrigin,
        byok_hashes: &HashSet<String>,
    ) {
        let fetched_at_ms = now_ms();
        let prune_am = am_slug_names(&models);
        let complete_client = origin == LayerOrigin::AvailableModelsClient && !models.is_empty();
        let last_client_count = self
            .buckets
            .lock()
            .get(&token)
            .and_then(|bucket| bucket.available.as_ref())
            .filter(|layer| layer.origin == LayerOrigin::AvailableModelsClient)
            .map(|layer| layer.models.len())
            .unwrap_or(0);
        let should_prune =
            complete_client && probe_may_prune_run_ready(origin, models.len(), last_client_count);
        {
            let mut guard = self.buckets.lock();
            let bucket = guard.entry(token).or_default();
            if should_prune {
                if let Some(run_ready) = bucket.run_ready.as_mut() {
                    run_ready.models.retain(|model| {
                        is_kin_to_am_set(&model.slug, &model.legacy_aliases, &prune_am)
                    });
                }
            }
            bucket.available = Some(Layer {
                models: models.clone(),
                fetched_at_ms,
                origin,
            });
        }
        self.persist_layer(token, "available_models", origin, fetched_at_ms, &models);
        if should_prune {
            if let Some(layer) = self
                .buckets
                .lock()
                .get(&token)
                .and_then(|bucket| bucket.run_ready.clone())
            {
                self.persist_layer(
                    token,
                    "run_ready",
                    layer.origin,
                    layer.fetched_at_ms,
                    &layer.models,
                );
            }
        }
        let _ = byok_hashes;
    }

    pub fn remember_run_ready(&self, token: TokenKey, models: Vec<OfficialSlug>) {
        let fetched_at_ms = now_ms();
        let origin = LayerOrigin::RunReadyHarvest;
        self.buckets.lock().entry(token).or_default().run_ready = Some(Layer {
            models: models.clone(),
            fetched_at_ms,
            origin,
        });
        self.persist_layer(token, "run_ready", origin, fetched_at_ms, &models);
    }

    pub fn harvest_run_ready(&self, token: TokenKey, ready: &pb::RunInferenceRunReady) {
        let Some(models) = ready
            .prompt_model_metadata
            .as_ref()
            .and_then(|metadata| metadata.subagent_model_config.as_ref())
            .map(|config| {
                config
                    .models
                    .iter()
                    .map(|policy| OfficialSlug {
                        slug: policy.slug.clone(),
                        advertised: policy.advertised,
                        valid: policy.valid,
                        blocked: policy.blocked,
                        legacy_aliases: policy.legacy_aliases.clone(),
                    })
                    .collect::<Vec<_>>()
            })
        else {
            return;
        };
        if !models.is_empty() {
            self.remember_run_ready(token, models);
        }
    }

    pub fn drop_byok_identities(&self, identities: &HashSet<String>) {
        if identities.is_empty() {
            return;
        }
        let mut touched = Vec::new();
        {
            let mut guard = self.buckets.lock();
            for (token, bucket) in guard.iter_mut() {
                let mut changed = false;
                if let Some(layer) = bucket.available.as_mut() {
                    let before = layer.models.len();
                    layer
                        .models
                        .retain(|model| !model_collides_identities(model, identities));
                    changed |= layer.models.len() != before;
                }
                if let Some(layer) = bucket.run_ready.as_mut() {
                    let before = layer.models.len();
                    layer
                        .models
                        .retain(|model| !model_collides_identities(model, identities));
                    changed |= layer.models.len() != before;
                }
                if changed {
                    touched.push(*token);
                }
            }
        }
        for token in touched {
            let bucket = self.buckets.lock().get(&token).cloned();
            let Some(bucket) = bucket else {
                continue;
            };
            if let Some(layer) = &bucket.available {
                self.persist_layer(
                    token,
                    "available_models",
                    layer.origin,
                    layer.fetched_at_ms,
                    &layer.models,
                );
            } else if let Some(store) = &self.store {
                let store = store.clone();
                tokio::spawn(async move {
                    let _ = store
                        .delete_official_catalog_token_layer(token, "available_models")
                        .await;
                });
            }
            if let Some(layer) = &bucket.run_ready {
                self.persist_layer(
                    token,
                    "run_ready",
                    layer.origin,
                    layer.fetched_at_ms,
                    &layer.models,
                );
            } else if let Some(store) = &self.store {
                let store = store.clone();
                tokio::spawn(async move {
                    let _ = store
                        .delete_official_catalog_token_layer(token, "run_ready")
                        .await;
                });
            }
        }
    }

    pub fn on_local_models_changed(
        &self,
        proxy: &CursorProxy,
        byok_hashes: HashSet<String>,
        identities: HashSet<String>,
    ) {
        self.drop_byok_identities(&identities);
        if let Some(headers) = self.last_auth_headers() {
            self.schedule_probe(proxy, &headers, byok_hashes);
        }
    }

    pub fn schedule_probe(
        &self,
        proxy: &CursorProxy,
        headers: &HeaderMap,
        byok_hashes: HashSet<String>,
    ) {
        if headers.get(header::AUTHORIZATION).is_none() {
            return;
        }
        if headers
            .get(header::AUTHORIZATION)
            .is_some_and(|value| value.as_bytes().is_empty())
        {
            return;
        }
        let token = Self::token_key(headers);
        if token == [0u8; 32] {
            return;
        }
        {
            let mut gate = self.probe_gate.lock();
            if gate.in_flight.contains(&token) {
                return;
            }
            if let Some(last) = gate.last_attempt.get(&token) {
                if last.elapsed() < PROBE_COOLDOWN {
                    return;
                }
            }
            gate.in_flight.insert(token);
        }
        self.probe_fetch_count.fetch_add(1, Ordering::SeqCst);
        let catalog = self.clone();
        let proxy = proxy.clone();
        let headers = headers.clone();
        tokio::spawn(async move {
            let body = catalog
                .last_auth
                .lock()
                .as_ref()
                .and_then(|auth| auth.last_available_models_body.clone());
            let result = tokio::time::timeout(
                FETCH_TIMEOUT,
                fetch_available_models(&proxy, &headers, body.as_deref()),
            )
            .await;
            let mut gate = catalog.probe_gate.lock();
            gate.in_flight.remove(&token);
            gate.last_attempt.insert(token, Instant::now());
            drop(gate);
            match result {
                Ok(Ok(view)) => {
                    let slugs = filter_official_slugs(&view, &byok_hashes);
                    catalog.remember_available_models(
                        token,
                        slugs,
                        LayerOrigin::AvailableModelsProbe,
                        &byok_hashes,
                    );
                }
                Ok(Err(error)) => {
                    tracing::warn!(%error, "official catalog AvailableModels probe failed");
                }
                Err(_) => {
                    tracing::warn!("official catalog AvailableModels probe timed out");
                }
            }
        });
    }

    pub async fn get_or_fetch(
        &self,
        token: TokenKey,
        headers: &HeaderMap,
        proxy: &CursorProxy,
        byok_hashes: &HashSet<String>,
    ) -> Vec<OfficialSlug> {
        self.capture_last_auth(headers, None);
        let merged = self.get(token, byok_hashes);
        if !merged.is_empty() {
            let bucket = self.buckets.lock().get(&token).cloned();
            let stale_available = bucket
                .as_ref()
                .and_then(|b| b.available.as_ref())
                .is_none_or(|layer| {
                    now_ms().saturating_sub(layer.fetched_at_ms) > CATALOG_TTL.as_millis() as i64
                });
            if stale_available && self.last_auth_headers().is_some() {
                if let Some(headers) = self.last_auth_headers() {
                    self.schedule_probe(proxy, &headers, byok_hashes.clone());
                }
            }
            return merged;
        }
        if token == [0u8; 32] {
            return Vec::new();
        }
        match tokio::time::timeout(FETCH_TIMEOUT, fetch_available_models(proxy, headers, None))
            .await
        {
            Ok(Ok(models)) => {
                let slugs = filter_official_slugs(&models, byok_hashes);
                self.remember_available_models(
                    token,
                    slugs.clone(),
                    LayerOrigin::AvailableModelsProbe,
                    byok_hashes,
                );
                slugs
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "official AvailableModels fetch failed");
                Vec::new()
            }
            Err(_) => {
                tracing::warn!("official AvailableModels fetch timed out");
                Vec::new()
            }
        }
    }

    fn persist_layer(
        &self,
        token: TokenKey,
        layer: &str,
        origin: LayerOrigin,
        fetched_at_ms: i64,
        models: &[OfficialSlug],
    ) {
        if token == [0u8; 32] {
            return;
        }
        let Some(store) = &self.store else {
            return;
        };
        let store = store.clone();
        let models = models.to_vec();
        let layer = layer.to_owned();
        tokio::spawn(async move {
            if let Err(error) = store
                .upsert_official_catalog_layer(token, &layer, origin, fetched_at_ms, &models)
                .await
            {
                tracing::warn!(%error, layer, "failed to persist official catalog layer");
            }
        });
    }
}

impl Default for OfficialCatalog {
    fn default() -> Self {
        Self::new()
    }
}

pub fn token_key_bytes(authorization: &[u8]) -> TokenKey {
    let digest = Sha256::digest(authorization);
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn merge_layers(bucket: Option<&TokenBucket>, byok_hashes: &HashSet<String>) -> Vec<OfficialSlug> {
    let Some(bucket) = bucket else {
        return Vec::new();
    };
    let mut merged = bucket
        .run_ready
        .as_ref()
        .map(|layer| layer.models.clone())
        .unwrap_or_default();
    let mut seen = slug_alias_set(&merged);
    if let Some(available) = &bucket.available {
        for model in &available.models {
            if model_collides_set(&seen, model) {
                continue;
            }
            seen.insert(model.slug.clone());
            for alias in &model.legacy_aliases {
                seen.insert(alias.clone());
            }
            merged.push(model.clone());
        }
    }
    merged.retain(|model| !model_collides_identities(model, byok_hashes));
    merged
}

fn slug_alias_set(models: &[OfficialSlug]) -> HashSet<String> {
    let mut set = HashSet::new();
    for model in models {
        set.insert(model.slug.clone());
        for alias in &model.legacy_aliases {
            set.insert(alias.clone());
        }
    }
    set
}

fn model_collides_set(seen: &HashSet<String>, model: &OfficialSlug) -> bool {
    if seen.contains(&model.slug) {
        return true;
    }
    model
        .legacy_aliases
        .iter()
        .any(|alias| seen.contains(alias))
}

fn model_collides_identities(model: &OfficialSlug, identities: &HashSet<String>) -> bool {
    identities.contains(&model.slug)
        || model
            .legacy_aliases
            .iter()
            .any(|alias| identities.contains(alias))
}

fn am_slug_names(models: &[OfficialSlug]) -> HashSet<String> {
    models.iter().map(|model| model.slug.clone()).collect()
}

fn probe_may_prune_run_ready(
    origin: LayerOrigin,
    model_count: usize,
    last_client_count: usize,
) -> bool {
    if origin == LayerOrigin::AvailableModelsProbe {
        let threshold = usize::max(8, last_client_count / 2);
        return model_count >= threshold;
    }
    origin == LayerOrigin::AvailableModelsClient
}

fn strip_cursor_prefix(value: &str) -> &str {
    value.strip_prefix("cursor-").unwrap_or(value)
}

fn is_kin_to_am_set(slug: &str, aliases: &[String], am: &HashSet<String>) -> bool {
    if am.contains(slug) || aliases.iter().any(|alias| am.contains(alias)) {
        return true;
    }
    let bare = strip_cursor_prefix(slug);
    for name in am {
        let other = strip_cursor_prefix(name);
        if bare == other
            || bare.starts_with(&format!("{other}-"))
            || other.starts_with(&format!("{bare}-"))
        {
            return true;
        }
        for alias in aliases {
            let alias_bare = strip_cursor_prefix(alias);
            if alias_bare == other
                || alias_bare.starts_with(&format!("{other}-"))
                || other.starts_with(&format!("{alias_bare}-"))
            {
                return true;
            }
        }
    }
    false
}

pub fn is_unknown_model_error(code: Option<&str>, message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    let mentions_model = message.contains("model");
    let known_phrases = [
        "unknown model",
        "model name is not valid",
        "ai model not found",
        "error_bad_model_name",
        "bad_model_name",
    ];
    if known_phrases.iter().any(|phrase| message.contains(phrase)) {
        return true;
    }
    if !mentions_model {
        return false;
    }
    matches!(
        code.map(str::to_ascii_lowercase).as_deref(),
        Some("not_found") | Some("invalid_argument")
    )
}

pub fn is_unknown_model_http_status(status: axum::http::StatusCode, has_body: bool) -> bool {
    if has_body {
        return false;
    }
    matches!(
        status,
        axum::http::StatusCode::BAD_REQUEST
            | axum::http::StatusCode::NOT_FOUND
            | axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE
    )
}

pub fn parse_connect_end_stream_error(payload: &[u8]) -> Option<(String, String)> {
    let value = serde_json::from_slice::<serde_json::Value>(payload).ok()?;
    let error = value.get("error")?;
    let code = error
        .get("code")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let message = error
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    Some((code, message))
}

#[derive(Clone, PartialEq, Message)]
struct AvailableModelsView {
    #[prost(string, repeated, tag = "1")]
    model_names: Vec<String>,
    #[prost(message, repeated, tag = "2")]
    models: Vec<AvailableModelView>,
    #[prost(map = "string, message", tag = "16")]
    subagent_model_configs: HashMap<String, FeatureModelConfigView>,
}

#[derive(Clone, PartialEq, Message)]
struct AvailableModelView {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bool, tag = "2")]
    default_on: bool,
    #[prost(bool, optional, tag = "4")]
    is_chat_only: Option<bool>,
    #[prost(bool, optional, tag = "5")]
    supports_agent: Option<bool>,
    #[prost(int32, optional, tag = "6")]
    degradation_status: Option<i32>,
    #[prost(message, repeated, tag = "30")]
    variants: Vec<VariantView>,
    #[prost(bool, optional, tag = "35")]
    is_hidden: Option<bool>,
    #[prost(string, repeated, tag = "36")]
    legacy_slugs: Vec<String>,
    #[prost(string, repeated, tag = "37")]
    id_aliases: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct VariantView {
    #[prost(string, optional, tag = "11")]
    legacy_slug: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
struct FeatureModelConfigView {
    #[prost(string, tag = "1")]
    default_model: String,
    #[prost(string, repeated, tag = "2")]
    fallback_models: Vec<String>,
    #[prost(string, repeated, tag = "3")]
    best_of_n_default_models: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
struct AvailableModelsRequest {
    #[prost(bool, tag = "1")]
    use_model_parameters: bool,
    #[prost(bool, tag = "2")]
    variants_will_be_shown_in_exploded_list: bool,
}

fn default_probe_request_body() -> Bytes {
    AvailableModelsRequest {
        use_model_parameters: true,
        variants_will_be_shown_in_exploded_list: true,
    }
    .encode_to_vec()
    .into()
}

fn decode_available_models(payload: &[u8]) -> Result<AvailableModelsView> {
    AvailableModelsView::decode(payload).map_err(Error::from)
}

pub fn slugs_from_available_models_payload(
    payload: &[u8],
    byok_hashes: &HashSet<String>,
) -> Result<Vec<OfficialSlug>> {
    let view = decode_available_models(payload)?;
    Ok(filter_official_slugs(&view, byok_hashes))
}

fn filter_official_slugs(
    view: &AvailableModelsView,
    byok_hashes: &HashSet<String>,
) -> Vec<OfficialSlug> {
    let mut slugs = HashSet::new();
    for model in &view.models {
        if model.is_chat_only == Some(true)
            || model.is_hidden == Some(true)
            || model.degradation_status == Some(2)
            || model.supports_agent == Some(false)
        {
            continue;
        }
        slugs.insert(model.name.clone());
        slugs.extend(model.legacy_slugs.iter().cloned());
        slugs.extend(model.id_aliases.iter().cloned());
        for variant in &model.variants {
            if let Some(legacy) = &variant.legacy_slug {
                slugs.insert(legacy.clone());
            }
        }
    }
    for config in view.subagent_model_configs.values() {
        slugs.insert(config.default_model.clone());
        slugs.extend(config.fallback_models.iter().cloned());
        slugs.extend(config.best_of_n_default_models.iter().cloned());
    }
    slugs.retain(|slug| !slug.is_empty() && slug != "default" && !byok_hashes.contains(slug));
    let mut ordered = slugs.into_iter().collect::<Vec<_>>();
    ordered.sort();
    ordered
        .into_iter()
        .map(|slug| OfficialSlug {
            slug,
            advertised: true,
            valid: true,
            blocked: false,
            legacy_aliases: Vec::new(),
        })
        .collect()
}

async fn fetch_available_models(
    proxy: &CursorProxy,
    headers: &HeaderMap,
    request_body: Option<&[u8]>,
) -> Result<AvailableModelsView> {
    static CONNECT_PROTOCOL_VERSION: axum::http::HeaderName =
        axum::http::HeaderName::from_static("connect-protocol-version");
    static CONNECT_ACCEPT_ENCODING: axum::http::HeaderName =
        axum::http::HeaderName::from_static("connect-accept-encoding");
    let mut request_headers = HeaderMap::new();
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        request_headers.insert(header::AUTHORIZATION, value.clone());
    }
    if let Some(value) = headers.get(header::COOKIE) {
        request_headers.insert(header::COOKIE, value.clone());
    }
    if let Some(value) = headers.get(&CONNECT_PROTOCOL_VERSION) {
        request_headers.insert(CONNECT_PROTOCOL_VERSION.clone(), value.clone());
    }
    request_headers.insert(
        CONNECT_ACCEPT_ENCODING.clone(),
        HeaderValue::from_static("identity"),
    );
    request_headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    request_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/proto"),
    );
    let body = request_body
        .map(Bytes::copy_from_slice)
        .unwrap_or_else(default_probe_request_body);
    let request = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/aiserver.v1.AiService/AvailableModels")
        .body(Body::from(body))
        .map_err(|error| Error::Protocol(error.to_string()))?;
    let mut request = request;
    *request.headers_mut() = request_headers;
    let upstream = proxy::forward_buffered(proxy, request).await?;
    let status = upstream.status;
    if status == axum::http::StatusCode::UNAUTHORIZED || status == axum::http::StatusCode::FORBIDDEN
    {
        return Err(Error::Protocol(format!(
            "AvailableModels upstream status {}",
            upstream.status
        )));
    }
    if !upstream.status.is_success() {
        return Err(Error::Protocol(format!(
            "AvailableModels upstream status {}",
            upstream.status
        )));
    }
    let payload = unary_payload(&upstream.body)?;
    decode_available_models(payload)
}

fn unary_payload(body: &Bytes) -> Result<&[u8]> {
    if body.len() >= 5 {
        let flags = body[0];
        let length = u32::from_be_bytes([body[1], body[2], body[3], body[4]]) as usize;
        if flags == 0 && length == body.len() - 5 {
            return Ok(&body[5..]);
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_view() -> AvailableModelsView {
        AvailableModelsView {
            model_names: vec!["m1".into()],
            models: vec![
                AvailableModelView {
                    name: "gpt-official".into(),
                    default_on: true,
                    is_chat_only: Some(false),
                    supports_agent: Some(true),
                    degradation_status: None,
                    variants: vec![VariantView {
                        legacy_slug: Some("cursor-gpt-variant".into()),
                    }],
                    is_hidden: Some(false),
                    legacy_slugs: vec!["legacy-gpt".into()],
                    id_aliases: vec![],
                },
                AvailableModelView {
                    name: "hidden".into(),
                    default_on: false,
                    is_chat_only: None,
                    supports_agent: None,
                    degradation_status: None,
                    variants: vec![],
                    is_hidden: Some(true),
                    legacy_slugs: vec![],
                    id_aliases: vec![],
                },
                AvailableModelView {
                    name: "chat-only".into(),
                    default_on: false,
                    is_chat_only: Some(true),
                    supports_agent: None,
                    degradation_status: None,
                    variants: vec![],
                    is_hidden: None,
                    legacy_slugs: vec![],
                    id_aliases: vec![],
                },
                AvailableModelView {
                    name: "disabled".into(),
                    default_on: false,
                    is_chat_only: None,
                    supports_agent: None,
                    degradation_status: Some(2),
                    variants: vec![],
                    is_hidden: None,
                    legacy_slugs: vec![],
                    id_aliases: vec![],
                },
            ],
            subagent_model_configs: HashMap::from([(
                "explore".into(),
                FeatureModelConfigView {
                    default_model: "explore-default".into(),
                    fallback_models: vec!["explore-fallback".into()],
                    best_of_n_default_models: vec![],
                },
            )]),
        }
    }

    fn slug(name: &str) -> OfficialSlug {
        OfficialSlug {
            slug: name.into(),
            advertised: true,
            valid: true,
            blocked: false,
            legacy_aliases: Vec::new(),
        }
    }

    #[test]
    fn filters_unusable_models_and_collects_slugs() {
        let byok = HashSet::new();
        let slugs = filter_official_slugs(&sample_view(), &byok);
        let names = slugs
            .iter()
            .map(|slug| slug.slug.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"gpt-official"));
        assert!(names.contains(&"legacy-gpt"));
        assert!(names.contains(&"cursor-gpt-variant"));
        assert!(names.contains(&"explore-default"));
        assert!(!names.contains(&"hidden"));
        assert!(!names.contains(&"chat-only"));
        assert!(!names.contains(&"disabled"));
    }

    #[test]
    fn available_models_does_not_replace_run_ready_union() {
        let catalog = OfficialCatalog::new();
        let token = [7u8; 32];
        let empty = HashSet::new();
        catalog.remember_available_models(
            token,
            vec![slug("approx")],
            LayerOrigin::AvailableModelsClient,
            &empty,
        );
        catalog.remember_run_ready(token, vec![slug("cursor-grok-4.6-high-fast")]);
        let slugs = catalog
            .get(token, &empty)
            .into_iter()
            .map(|slug| slug.slug)
            .collect::<HashSet<_>>();
        assert!(slugs.contains("approx"));
        assert!(slugs.contains("cursor-grok-4.6-high-fast"));
        catalog.remember_available_models(
            token,
            vec![slug("grok-4.6")],
            LayerOrigin::AvailableModelsClient,
            &empty,
        );
        let slugs = catalog
            .get(token, &empty)
            .into_iter()
            .map(|slug| slug.slug)
            .collect::<HashSet<_>>();
        assert!(slugs.contains("grok-4.6"));
        assert!(slugs.contains("cursor-grok-4.6-high-fast"));
    }

    #[test]
    fn client_snapshot_prunes_unrelated_harvest_slug() {
        let catalog = OfficialCatalog::new();
        let token = [8u8; 32];
        let empty = HashSet::new();
        catalog.remember_run_ready(
            token,
            vec![
                slug("cursor-grok-4.6-high-fast"),
                OfficialSlug {
                    slug: "old-model".into(),
                    advertised: true,
                    valid: true,
                    blocked: false,
                    legacy_aliases: vec!["old-model".into()],
                },
            ],
        );
        catalog.remember_available_models(
            token,
            vec![slug("grok-4.6")],
            LayerOrigin::AvailableModelsClient,
            &empty,
        );
        let slugs = catalog
            .get(token, &empty)
            .into_iter()
            .map(|slug| slug.slug)
            .collect::<HashSet<_>>();
        assert!(slugs.contains("cursor-grok-4.6-high-fast"));
        assert!(!slugs.contains("old-model"));
    }

    #[test]
    fn probe_available_models_does_not_prune_run_ready() {
        let catalog = OfficialCatalog::new();
        let token = [11u8; 32];
        let empty = HashSet::new();
        catalog.remember_run_ready(token, vec![slug("cursor-grok-4.6-high-fast")]);
        catalog.remember_available_models(
            token,
            vec![slug("a"), slug("b")],
            LayerOrigin::AvailableModelsProbe,
            &empty,
        );
        assert!(catalog
            .get(token, &empty)
            .iter()
            .any(|model| model.slug == "cursor-grok-4.6-high-fast"));
    }

    #[test]
    fn read_time_filters_byok_identities() {
        let catalog = OfficialCatalog::new();
        let token = [12u8; 32];
        catalog.remember_run_ready(
            token,
            vec![OfficialSlug {
                slug: "byokhash12345678".into(),
                advertised: true,
                valid: true,
                blocked: false,
                legacy_aliases: vec![],
            }],
        );
        let hashes = HashSet::from(["byokhash12345678".into()]);
        assert!(catalog.get(token, &hashes).is_empty());
    }

    #[test]
    fn ttl_does_not_empty_get() {
        let catalog = OfficialCatalog::new();
        let token = [13u8; 32];
        let empty = HashSet::new();
        {
            let mut guard = catalog.buckets.lock();
            guard.insert(
                token,
                TokenBucket {
                    available: Some(Layer {
                        models: vec![slug("stale")],
                        fetched_at_ms: now_ms() - CATALOG_TTL.as_millis() as i64 - 60_000,
                        origin: LayerOrigin::AvailableModelsClient,
                    }),
                    run_ready: None,
                },
            );
        }
        assert!(!catalog.get(token, &empty).is_empty());
    }

    #[test]
    fn unknown_model_error_matching() {
        assert!(is_unknown_model_error(
            Some("not_found"),
            "AI Model Not Found Model name is not valid: \"x\""
        ));
        assert!(!is_unknown_model_error(
            Some("not_found"),
            "resource missing"
        ));
        assert!(is_unknown_model_error(
            Some("invalid_argument"),
            "unknown model foo"
        ));
    }

    #[tokio::test]
    async fn sqlite_reload_restores_run_ready_slug() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let catalog = OfficialCatalog::with_store(Some(store.clone()));
        let token = [21u8; 32];
        let empty = HashSet::new();
        catalog.remember_run_ready(token, vec![slug("cursor-grok-4.6-high-fast")]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let reloaded = OfficialCatalog::load(store).await.unwrap();
        assert!(reloaded
            .get(token, &empty)
            .iter()
            .any(|model| model.slug == "cursor-grok-4.6-high-fast"));
    }

    #[tokio::test]
    async fn zero_token_key_is_not_persisted() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let catalog = OfficialCatalog::with_store(Some(store.clone()));
        catalog.remember_run_ready([0u8; 32], vec![slug("ignored")]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(store
            .load_official_catalog_layers()
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn probe_debounce_limits_concurrent_spawns() {
        use crate::api::cursor::proxy::CursorProxy;
        use crate::network::NetworkClients;

        let store = Store::connect("sqlite::memory:").await.unwrap();
        let catalog = OfficialCatalog::with_store(Some(store.clone()));
        let proxy = CursorProxy::cursor(NetworkClients::new(store));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer probe-test"),
        );
        let empty = HashSet::new();
        catalog.schedule_probe(&proxy, &headers, empty.clone());
        catalog.schedule_probe(&proxy, &headers, empty);
        assert_eq!(catalog.probe_fetch_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn last_auth_not_written_to_sqlite() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let catalog = OfficialCatalog::with_store(Some(store.clone()));
        let token = [22u8; 32];
        catalog.remember_run_ready(token, vec![slug("x")]);
        tokio::time::sleep(Duration::from_millis(50)).await;
        let blob: Option<String> =
            sqlx::query_scalar("SELECT models_json FROM official_catalog_layers WHERE layer = ?")
                .bind("run_ready")
                .fetch_optional(store.pool())
                .await
                .unwrap();
        let blob = blob.unwrap_or_default();
        assert!(!blob.contains("Bearer"));
    }
}
