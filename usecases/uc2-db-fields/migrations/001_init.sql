-- uc2: sealed customer fields. Every PII column holds a PQL seal_batch field (bytea); each batch
-- has one data-key record in uc2_data_keys. Rotation rewrites uc2_data_keys only.
CREATE TABLE IF NOT EXISTS uc2_data_keys (
  id         bytea PRIMARY KEY,          -- batch id (16 bytes), stable across rotation
  record     bytea NOT NULL,             -- PQLK data-key record (1271 bytes)
  kid        text  NOT NULL,             -- keyset key that wraps the record (hex)
  created_at timestamptz NOT NULL DEFAULT now(),
  rotated_at timestamptz
);
CREATE INDEX IF NOT EXISTS uc2_data_keys_kid ON uc2_data_keys (kid);

CREATE TABLE IF NOT EXISTS uc2_customers (
  id         text  PRIMARY KEY,
  batch_id   bytea NOT NULL REFERENCES uc2_data_keys (id),
  name       bytea NOT NULL,
  email      bytea NOT NULL,
  ssn        bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
