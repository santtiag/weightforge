CREATE TABLE IF NOT EXISTS denylists (
    id INTEGER PRIMARY KEY,
    version INTEGER NOT NULL,
    authority TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    doc_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
