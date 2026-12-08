CREATE TABLE api_keys (
  id          bigserial PRIMARY KEY,
  name        text NOT NULL,
  key_hash    char(64) NOT NULL UNIQUE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at  timestamptz
);

-- A domain a customer owns, the hosts on it to scan, and how often. Scans run only once ownership is proven by a DNS TXT record.
CREATE TABLE targets (
  id              bigserial PRIMARY KEY,
  api_key_id      bigint NOT NULL REFERENCES api_keys(id),
  domain          text NOT NULL,
  hosts           text[] NOT NULL,
  verify_token    text NOT NULL,
  verified_at     timestamptz,
  interval_hours  int NOT NULL DEFAULT 24,
  next_scan_at    timestamptz NOT NULL DEFAULT now(),
  alert_url       text,
  alert_secret    text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (api_key_id, domain)
);
CREATE INDEX targets_due_idx ON targets (next_scan_at) WHERE verified_at IS NOT NULL;

-- One scan of a target: a queue job (queued, running) and then its result.
CREATE TABLE scans (
  id            bigserial PRIMARY KEY,
  target_id     bigint NOT NULL REFERENCES targets(id),
  trigger       text NOT NULL CHECK (trigger IN ('scheduled', 'manual')),
  status        text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
  attempts      int NOT NULL DEFAULT 0,
  run_after     timestamptz NOT NULL DEFAULT now(),
  locked_until  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  hosts         jsonb,
  findings      jsonb,
  report        jsonb,
  new_findings  int,
  alert_status  text CHECK (alert_status IN ('none', 'sent', 'failed')),
  error         text
);
-- At most one scan queued or running per target, so a schedule tick and a manual trigger cannot pile up.
CREATE UNIQUE INDEX scans_active_idx ON scans (target_id) WHERE status IN ('queued', 'running');
CREATE INDEX scans_queue_idx ON scans (run_after, id) WHERE status = 'queued';
CREATE INDEX scans_stale_idx ON scans (locked_until) WHERE status = 'running';
CREATE INDEX scans_target_idx ON scans (target_id, id DESC);
