/**
 * Migrations, applied in order. The schema version is the number of entries
 * applied; never edit an entry once released, append a new one.
 * No page bodies are stored anywhere: only the finished report JSON.
 */
export const MIGRATIONS: readonly string[] = [
  `
  CREATE TABLE scans (
    id           TEXT PRIMARY KEY,
    url          TEXT NOT NULL,
    host_key     TEXT NOT NULL,
    ip_hash      TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('queued','running','done','failed')),
    created_at   TEXT NOT NULL,
    started_at   TEXT,
    finished_at  TEXT,
    stage        TEXT,
    checks_done  INTEGER,
    error_code   TEXT,
    report_json  TEXT
  );
  CREATE INDEX scans_created_at ON scans(created_at);
  CREATE INDEX scans_host_key_created_at ON scans(host_key, created_at);
  CREATE INDEX scans_url_created_at ON scans(url, created_at);

  CREATE TABLE report_links (
    token_hash TEXT PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL
  );
  CREATE INDEX report_links_expires_at ON report_links(expires_at);
  CREATE INDEX report_links_scan_id ON report_links(scan_id);

  CREATE TABLE email_requests (
    id         TEXT PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    email_hash TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    created_at TEXT NOT NULL
  );
  CREATE INDEX email_requests_scan_id ON email_requests(scan_id);
  CREATE INDEX email_requests_email_hash ON email_requests(email_hash);

  -- No foreign key to scans: a lead outlives its scan and carries a snapshot.
  CREATE TABLE leads (
    id               TEXT PRIMARY KEY,
    scan_id          TEXT NOT NULL,
    finding_id       TEXT NOT NULL,
    name             TEXT NOT NULL,
    email            TEXT NOT NULL,
    email_hash       TEXT NOT NULL,
    note             TEXT,
    scan_url         TEXT NOT NULL,
    scan_score       REAL,
    finding_title    TEXT NOT NULL,
    finding_severity TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('pending','forwarded')),
    created_at       TEXT NOT NULL
  );
  CREATE INDEX leads_email_hash ON leads(email_hash);

  -- key is an already-hashed string; ts is epoch milliseconds.
  CREATE TABLE limits (
    key TEXT NOT NULL,
    ts  INTEGER NOT NULL
  );
  CREATE INDEX limits_key_ts ON limits(key, ts);

  CREATE TABLE meta (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
  );
  `,
  // Version 2: when an email attempt was last claimed (see Store.claimEmailAttempt).
  `
  ALTER TABLE email_requests ADD COLUMN last_attempt_at TEXT;
  `,
  // Version 3: a lead the receiver refused for good (HTTP 400, 404, 410, 413 or 422 only). The row is kept,
  // stays status 'pending' (the CHECK cannot change in place) but is skipped everywhere by failed_at.
  `
  ALTER TABLE leads ADD COLUMN failed_at TEXT;
  ALTER TABLE leads ADD COLUMN failed_status INTEGER;
  ALTER TABLE leads ADD COLUMN failure_alerted INTEGER NOT NULL DEFAULT 0;
  `,
];
