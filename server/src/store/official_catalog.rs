//! Persists official model catalog snapshots per auth token hash.
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::{
    cursor::services::official_catalog::{LayerOrigin, OfficialSlug, TokenKey},
    Result,
};

use super::Store;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistedLayerRow {
    pub token_key: TokenKey,
    pub layer: String,
    pub origin: LayerOrigin,
    pub fetched_at_ms: i64,
    pub models: Vec<OfficialSlug>,
}

fn origin_to_db(origin: LayerOrigin) -> &'static str {
    match origin {
        LayerOrigin::AvailableModelsClient => "available_models_client",
        LayerOrigin::AvailableModelsProbe => "available_models_probe",
        LayerOrigin::RunReadyHarvest => "run_ready_harvest",
    }
}

fn origin_from_db(value: &str) -> Option<LayerOrigin> {
    match value {
        "available_models_client" => Some(LayerOrigin::AvailableModelsClient),
        "available_models_probe" => Some(LayerOrigin::AvailableModelsProbe),
        "run_ready_harvest" => Some(LayerOrigin::RunReadyHarvest),
        _ => None,
    }
}

#[derive(Serialize, Deserialize)]
struct SlugRow {
    slug: String,
    advertised: bool,
    valid: bool,
    blocked: bool,
    legacy_aliases: Vec<String>,
}

impl From<&OfficialSlug> for SlugRow {
    fn from(slug: &OfficialSlug) -> Self {
        Self {
            slug: slug.slug.clone(),
            advertised: slug.advertised,
            valid: slug.valid,
            blocked: slug.blocked,
            legacy_aliases: slug.legacy_aliases.clone(),
        }
    }
}

impl From<SlugRow> for OfficialSlug {
    fn from(row: SlugRow) -> Self {
        Self {
            slug: row.slug,
            advertised: row.advertised,
            valid: row.valid,
            blocked: row.blocked,
            legacy_aliases: row.legacy_aliases,
        }
    }
}

fn encode_models(models: &[OfficialSlug]) -> Result<String> {
    let rows = models.iter().map(SlugRow::from).collect::<Vec<_>>();
    serde_json::to_string(&rows).map_err(Into::into)
}

fn decode_models(payload: &str) -> Result<Vec<OfficialSlug>> {
    let rows = serde_json::from_str::<Vec<SlugRow>>(payload)?;
    Ok(rows.into_iter().map(OfficialSlug::from).collect())
}

impl Store {
    pub async fn load_official_catalog_layers(&self) -> Result<Vec<PersistedLayerRow>> {
        let rows = sqlx::query(
            "SELECT token_key, layer, origin, fetched_at_ms, models_json
             FROM official_catalog_layers",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.try_get("token_key")?;
            if bytes.len() != 32 {
                continue;
            }
            let mut token_key = [0u8; 32];
            token_key.copy_from_slice(&bytes);
            if token_key == [0u8; 32] {
                continue;
            }
            let layer: String = row.try_get("layer")?;
            let origin_raw: String = row.try_get("origin")?;
            let Some(origin) = origin_from_db(&origin_raw) else {
                continue;
            };
            let fetched_at_ms: i64 = row.try_get("fetched_at_ms")?;
            let models_json: String = row.try_get("models_json")?;
            let models = decode_models(&models_json)?;
            out.push(PersistedLayerRow {
                token_key,
                layer,
                origin,
                fetched_at_ms,
                models,
            });
        }
        Ok(out)
    }

    pub async fn upsert_official_catalog_layer(
        &self,
        token_key: TokenKey,
        layer: &str,
        origin: LayerOrigin,
        fetched_at_ms: i64,
        models: &[OfficialSlug],
    ) -> Result<()> {
        if token_key == [0u8; 32] {
            return Ok(());
        }
        let models_json = encode_models(models)?;
        let origin_db = origin_to_db(origin);
        let _write = self.writes.lock().await;
        sqlx::query(
            "INSERT INTO official_catalog_layers (token_key, layer, origin, fetched_at_ms, models_json)
             VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(token_key, layer) DO UPDATE SET
                origin = excluded.origin,
                fetched_at_ms = excluded.fetched_at_ms,
                models_json = excluded.models_json",
        )
        .bind(token_key.as_slice())
        .bind(layer)
        .bind(origin_db)
        .bind(fetched_at_ms)
        .bind(models_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_official_catalog_stale(&self, before_ms: i64) -> Result<u64> {
        let _write = self.writes.lock().await;
        let result = sqlx::query("DELETE FROM official_catalog_layers WHERE fetched_at_ms < ?")
            .bind(before_ms)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    pub async fn delete_official_catalog_token_layer(
        &self,
        token_key: TokenKey,
        layer: &str,
    ) -> Result<()> {
        if token_key == [0u8; 32] {
            return Ok(());
        }
        let _write = self.writes.lock().await;
        sqlx::query("DELETE FROM official_catalog_layers WHERE token_key = ? AND layer = ?")
            .bind(token_key.as_slice())
            .bind(layer)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::now_ms;
    use super::*;

    #[tokio::test]
    async fn round_trip_layer_without_bearer_in_db() {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let token = [9u8; 32];
        let models = vec![OfficialSlug {
            slug: "cursor-grok".into(),
            advertised: true,
            valid: true,
            blocked: false,
            legacy_aliases: vec!["grok".into()],
        }];
        let fetched = now_ms();
        store
            .upsert_official_catalog_layer(
                token,
                "run_ready",
                LayerOrigin::RunReadyHarvest,
                fetched,
                &models,
            )
            .await
            .unwrap();
        let rows = store.load_official_catalog_layers().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].models[0].slug, "cursor-grok");
        let blob: String = sqlx::query_scalar(
            "SELECT group_concat(models_json || origin, '|') FROM official_catalog_layers",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
        assert!(!blob.contains("Bearer"));
        assert!(!blob.contains("eyJ"));
    }
}
