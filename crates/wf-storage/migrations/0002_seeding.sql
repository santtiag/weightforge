CREATE TABLE IF NOT EXISTS seeding_jobs (
    manifest_digest TEXT PRIMARY KEY NOT NULL,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    seed_ratio REAL NOT NULL DEFAULT 2.0,
    bytes_uploaded INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
