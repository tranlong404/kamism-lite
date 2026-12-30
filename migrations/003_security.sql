ALTER TABLE payloads ADD COLUMN watermark_offsets TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS payload_watermarks (
    id TEXT PRIMARY KEY,
    watermark_hex TEXT NOT NULL UNIQUE,
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    card_id TEXT NOT NULL,
    card_code TEXT NOT NULL,
    device_id TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    payload_version TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_watermarks_card ON payload_watermarks(card_code);
