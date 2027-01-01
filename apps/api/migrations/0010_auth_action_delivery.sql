-- Separate account approval from email verification and support one-time auth actions.
ALTER TABLE users
  ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;

ALTER TABLE users
  DROP CONSTRAINT IF EXISTS users_account_status_check;

ALTER TABLE users
  ADD CONSTRAINT users_account_status_check
  CHECK (account_status IN ('PENDING','PENDING_VERIFICATION','ACTIVE','SUSPENDED','REJECTED','DELETED'));

ALTER TABLE users
  DROP CONSTRAINT IF EXISTS users_active_requires_verified_email_check;

ALTER TABLE users
  ADD CONSTRAINT users_active_requires_verified_email_check
  CHECK (account_status <> 'ACTIVE' OR email_verified_at IS NOT NULL);

CREATE TABLE IF NOT EXISTS auth_action_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose VARCHAR(24) NOT NULL CHECK (purpose IN (
    'EMAIL_VERIFICATION','PASSWORD_RESET','EMAIL_CHANGE'
  )),
  token_hash CHAR(64) NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (consumed_at IS NULL OR consumed_at >= created_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS one_unconsumed_auth_action_per_user_purpose
  ON auth_action_tokens (user_id, purpose)
  WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS auth_action_tokens_expiry_idx
  ON auth_action_tokens (expires_at)
  WHERE consumed_at IS NULL;

-- Sensitive delivery payloads are encrypted by the API before insertion.
-- The outbox stores no plaintext recipient, verification code, or reset token.
CREATE TABLE IF NOT EXISTS notification_outbox (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  channel VARCHAR(8) NOT NULL CHECK (channel IN ('EMAIL','SMS')),
  template_key VARCHAR(48) NOT NULL,
  payload_ciphertext BYTEA NOT NULL,
  payload_nonce BYTEA NOT NULL CHECK (octet_length(payload_nonce) = 12),
  payload_auth_tag BYTEA NOT NULL CHECK (octet_length(payload_auth_tag) = 16),
  status VARCHAR(16) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING','PROCESSING','SENT','FAILED')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at TIMESTAMPTZ,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status = 'SENT') = (sent_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS notification_outbox_dispatch_idx
  ON notification_outbox (status, available_at, created_at);
