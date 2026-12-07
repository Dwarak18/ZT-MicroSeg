CREATE TABLE IF NOT EXISTS device_state (
  device_id VARCHAR(17) PRIMARY KEY,
  snapshot JSONB NOT NULL
);
