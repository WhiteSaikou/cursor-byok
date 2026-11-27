CREATE TABLE official_catalog_layers (
    token_key     BLOB    NOT NULL CHECK(length(token_key) = 32),
    layer         TEXT    NOT NULL CHECK(layer IN ('available_models', 'run_ready')),
    origin        TEXT    NOT NULL,
    fetched_at_ms INTEGER NOT NULL,
    models_json   TEXT    NOT NULL,
    PRIMARY KEY (token_key, layer)
);

CREATE INDEX official_catalog_layers_fetched
ON official_catalog_layers(fetched_at_ms);