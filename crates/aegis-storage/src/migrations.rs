//! Versioned schema migrations, tracked through SQLite's `user_version` pragma.

use anyhow::{bail, Result};
use rusqlite::Connection;

/// Rebuilds a rollup table with the network owner in its key, which SQLite cannot change in place.
/// Traffic from before the upgrade has an unknown owner.
macro_rules! add_network_owner {
    ($table:literal) => {
        concat!(
            "CREATE TABLE rebuilt (
                bucket_start_ms  INTEGER NOT NULL,
                exe_path         TEXT NOT NULL COLLATE NOCASE,
                domain           TEXT NOT NULL COLLATE NOCASE,
                country_code     TEXT NOT NULL COLLATE NOCASE,
                city             TEXT NOT NULL,
                asn              INTEGER NOT NULL,
                org              TEXT NOT NULL,
                bytes_sent       INTEGER NOT NULL,
                bytes_received   INTEGER NOT NULL,
                connection_count INTEGER NOT NULL,
                blocked_count    INTEGER NOT NULL,
                PRIMARY KEY (bucket_start_ms, exe_path, domain, country_code, city, asn, org)
            ) WITHOUT ROWID;
            INSERT INTO rebuilt
            SELECT bucket_start_ms, exe_path, domain, country_code, city, 0, '',
                   bytes_sent, bytes_received, connection_count, blocked_count
            FROM ",
            $table,
            "; DROP TABLE ",
            $table,
            "; ALTER TABLE rebuilt RENAME TO ",
            $table,
            ";"
        )
    };
}

/// Each entry upgrades the schema by one version. Never edit a released entry, append a new one.
pub(crate) const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE connections (
    id             TEXT PRIMARY KEY,
    pid            INTEGER NOT NULL,
    exe_path       TEXT NOT NULL COLLATE NOCASE,
    app_name       TEXT NOT NULL COLLATE NOCASE,
    publisher      TEXT,
    is_signed      INTEGER NOT NULL,
    protocol       TEXT NOT NULL,
    direction      TEXT NOT NULL,
    local_ip       TEXT NOT NULL,
    local_port     INTEGER NOT NULL,
    remote_ip      TEXT NOT NULL COLLATE NOCASE,
    remote_port    INTEGER NOT NULL,
    domain         TEXT COLLATE NOCASE,
    country_code   TEXT COLLATE NOCASE,
    country_name   TEXT,
    city           TEXT,
    latitude       REAL,
    longitude      REAL,
    asn            INTEGER,
    org            TEXT,
    bytes_sent     INTEGER NOT NULL,
    bytes_received INTEGER NOT NULL,
    action         TEXT NOT NULL,
    first_seen_ms  INTEGER NOT NULL,
    last_seen_ms   INTEGER NOT NULL,
    is_active      INTEGER NOT NULL
);
CREATE INDEX idx_connections_last_seen ON connections(last_seen_ms DESC);
CREATE INDEX idx_connections_exe       ON connections(exe_path, last_seen_ms DESC);
CREATE INDEX idx_connections_app       ON connections(app_name, last_seen_ms DESC);
CREATE INDEX idx_connections_country   ON connections(country_code, last_seen_ms DESC);
CREATE INDEX idx_connections_action    ON connections(action, last_seen_ms DESC);
CREATE INDEX idx_connections_domain    ON connections(domain);
CREATE INDEX idx_connections_remote_ip ON connections(remote_ip);
CREATE INDEX idx_connections_active    ON connections(exe_path, last_seen_ms) WHERE is_active = 1;

CREATE TABLE throughput_samples (
    timestamp_ms       INTEGER PRIMARY KEY,
    upload_bps         INTEGER NOT NULL,
    download_bps       INTEGER NOT NULL,
    active_connections INTEGER NOT NULL,
    blocked_count      INTEGER NOT NULL
);
-- One row per minute, so 24h..all charts never scan millions of per-second samples.
CREATE TABLE throughput_minutely (
    bucket_start_ms    INTEGER PRIMARY KEY,
    bytes_sent         INTEGER NOT NULL,
    bytes_received     INTEGER NOT NULL,
    sample_count       INTEGER NOT NULL,
    active_connections INTEGER NOT NULL,
    blocked_count      INTEGER NOT NULL
);

-- '' stands for "unknown" because NULLs never collide in a primary key.
CREATE TABLE bandwidth_rollups_hourly (
    bucket_start_ms  INTEGER NOT NULL,
    exe_path         TEXT NOT NULL COLLATE NOCASE,
    domain           TEXT NOT NULL COLLATE NOCASE,
    country_code     TEXT NOT NULL COLLATE NOCASE,
    city             TEXT NOT NULL,
    bytes_sent       INTEGER NOT NULL,
    bytes_received   INTEGER NOT NULL,
    connection_count INTEGER NOT NULL,
    blocked_count    INTEGER NOT NULL,
    PRIMARY KEY (bucket_start_ms, exe_path, domain, country_code, city)
) WITHOUT ROWID;
-- Same shape at minute resolution, kept for two hours, so 15m/1h totals are exact.
CREATE TABLE bandwidth_rollups_minutely (
    bucket_start_ms  INTEGER NOT NULL,
    exe_path         TEXT NOT NULL COLLATE NOCASE,
    domain           TEXT NOT NULL COLLATE NOCASE,
    country_code     TEXT NOT NULL COLLATE NOCASE,
    city             TEXT NOT NULL,
    bytes_sent       INTEGER NOT NULL,
    bytes_received   INTEGER NOT NULL,
    connection_count INTEGER NOT NULL,
    blocked_count    INTEGER NOT NULL,
    PRIMARY KEY (bucket_start_ms, exe_path, domain, country_code, city)
) WITHOUT ROWID;
-- Same shape at day resolution, so 30d and all-time queries stay fast.
CREATE TABLE bandwidth_rollups_daily (
    bucket_start_ms  INTEGER NOT NULL,
    exe_path         TEXT NOT NULL COLLATE NOCASE,
    domain           TEXT NOT NULL COLLATE NOCASE,
    country_code     TEXT NOT NULL COLLATE NOCASE,
    city             TEXT NOT NULL,
    bytes_sent       INTEGER NOT NULL,
    bytes_received   INTEGER NOT NULL,
    connection_count INTEGER NOT NULL,
    blocked_count    INTEGER NOT NULL,
    PRIMARY KEY (bucket_start_ms, exe_path, domain, country_code, city)
) WITHOUT ROWID;
CREATE TABLE geo_places (
    country_code TEXT NOT NULL COLLATE NOCASE,
    city         TEXT NOT NULL,
    country_name TEXT NOT NULL,
    latitude     REAL NOT NULL,
    longitude    REAL NOT NULL,
    PRIMARY KEY (country_code, city)
) WITHOUT ROWID;

CREATE TABLE firewall_rules (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    enabled       INTEGER NOT NULL,
    action        TEXT NOT NULL,
    exe_path      TEXT COLLATE NOCASE,
    remote_ip     TEXT,
    remote_cidr   TEXT,
    domain        TEXT COLLATE NOCASE,
    remote_port   INTEGER,
    protocol      TEXT,
    direction     TEXT,
    priority      INTEGER NOT NULL,
    notes         TEXT,
    hit_count     INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER
);
CREATE INDEX idx_rules_enabled_priority ON firewall_rules(enabled, priority DESC);
CREATE INDEX idx_rules_exe              ON firewall_rules(exe_path);

CREATE TABLE anomaly_alerts (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    severity     TEXT NOT NULL,
    title        TEXT NOT NULL,
    description  TEXT NOT NULL,
    app_name     TEXT NOT NULL,
    exe_path     TEXT NOT NULL COLLATE NOCASE,
    remote_ip    TEXT,
    domain       TEXT COLLATE NOCASE,
    country_code TEXT,
    timestamp_ms INTEGER NOT NULL,
    acknowledged INTEGER NOT NULL
);
CREATE INDEX idx_alerts_timestamp ON anomaly_alerts(timestamp_ms DESC);
CREATE INDEX idx_alerts_ack       ON anomaly_alerts(acknowledged, timestamp_ms DESC);
CREATE INDEX idx_alerts_severity  ON anomaly_alerts(severity, timestamp_ms DESC);

CREATE TABLE known_apps (
    exe_path           TEXT PRIMARY KEY COLLATE NOCASE,
    app_name           TEXT NOT NULL,
    publisher          TEXT,
    is_signed          INTEGER NOT NULL,
    contacted_internet INTEGER NOT NULL,
    first_seen_ms      INTEGER NOT NULL,
    last_seen_ms       INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE known_app_countries (
    exe_path      TEXT NOT NULL COLLATE NOCASE,
    country_code  TEXT NOT NULL COLLATE NOCASE,
    first_seen_ms INTEGER NOT NULL,
    PRIMARY KEY (exe_path, country_code)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
);
"#,
    // 0 and '' stand for "unknown" in the new columns, as in the rest of the key.
    concat!(
        add_network_owner!("bandwidth_rollups_minutely"),
        add_network_owner!("bandwidth_rollups_hourly"),
        add_network_owner!("bandwidth_rollups_daily"),
        // Every sample used to count as one second.
        "ALTER TABLE throughput_minutely RENAME COLUMN sample_count TO duration_ms;
         UPDATE throughput_minutely SET duration_ms = duration_ms * 1000;"
    ),
];

/// Upgrades the database to the newest schema, one transaction per version.
pub(crate) fn migrate(conn: &mut Connection) -> Result<()> {
    let applied = schema_version(conn)?;
    for (version, sql) in MIGRATIONS.iter().enumerate().skip(applied) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (version + 1) as i64)?;
        tx.commit()?;
    }
    Ok(())
}

/// Fails unless the database has exactly the schema this build understands.
pub(crate) fn ensure_current(conn: &Connection) -> Result<()> {
    let version = schema_version(conn)?;
    if version != MIGRATIONS.len() {
        bail!(
            "database schema version {version} does not match the expected version {}; start the AegisNet app once to upgrade it",
            MIGRATIONS.len()
        );
    }
    Ok(())
}

fn schema_version(conn: &Connection) -> Result<usize> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let version = usize::try_from(version)?;
    if version > MIGRATIONS.len() {
        bail!("database was created by a newer AegisNet version (schema {version})");
    }
    Ok(version)
}
