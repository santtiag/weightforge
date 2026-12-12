CREATE TABLE IF NOT EXISTS mirrors (
    mirror_id TEXT PRIMARY KEY NOT NULL,
    base_url TEXT NOT NULL,
    region TEXT NOT NULL,
    is_private INTEGER NOT NULL DEFAULT 0,
    uptime_score REAL NOT NULL DEFAULT 1.0,
    poa_score REAL NOT NULL DEFAULT 1.0,
    avg_rtt_ms REAL NOT NULL DEFAULT 50.0,
    status TEXT NOT NULL DEFAULT 'healthy',
    updated_at TEXT NOT NULL
);
