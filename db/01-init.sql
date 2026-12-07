-- Runs once, when the Postgres data directory is created for the first time

CREATE TABLE IF NOT EXISTS readings (
    id          BIGSERIAL        PRIMARY KEY,
    stream_id   VARCHAR(32)      NOT NULL UNIQUE,          -- Redis entry ID, makes retries safe
    device_id   VARCHAR(64)      NOT NULL,
    metric      VARCHAR(32)      NOT NULL,
    value       DOUBLE PRECISION NOT NULL,
    unit        VARCHAR(8)       NOT NULL,
    event_time  TIMESTAMPTZ      NOT NULL,
    status      VARCHAR(16)      NOT NULL DEFAULT 'ok' CHECK (status IN ('ok', 'repaired', 'imputed')),
    note        TEXT,                                       -- what was changed, if anything
    received_at TIMESTAMPTZ      NOT NULL DEFAULT now()
);

-- used to find the nearest-in-time reading of the same sensor
CREATE INDEX IF NOT EXISTS ix_readings_lookup
    ON readings (device_id, metric, event_time);

CREATE TABLE IF NOT EXISTS rejected_events (
    id          BIGSERIAL    PRIMARY KEY,
    stream_id   VARCHAR(32)  NOT NULL UNIQUE,
    reason      VARCHAR(64)  NOT NULL,
    raw_payload TEXT,
    rejected_at TIMESTAMPTZ  NOT NULL DEFAULT now()
);