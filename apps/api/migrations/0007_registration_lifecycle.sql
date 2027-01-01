-- Secure registration-status access and enforce the rejected-account retention window.
ALTER TABLE registration_applications
  ADD COLUMN IF NOT EXISTS rejected_at TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS purge_after TIMESTAMPTZ;

ALTER TABLE registration_applications
  DROP CONSTRAINT IF EXISTS registration_applications_rejection_retention_check;

ALTER TABLE registration_applications
  ADD CONSTRAINT registration_applications_rejection_retention_check
  CHECK (
    (status = 'REJECTED' AND rejected_at IS NOT NULL AND purge_after IS NOT NULL AND purge_after >= rejected_at)
    OR
    (status <> 'REJECTED' AND rejected_at IS NULL AND purge_after IS NULL)
  );

CREATE TABLE IF NOT EXISTS registration_status_tokens (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id UUID NOT NULL UNIQUE REFERENCES registration_applications(id) ON DELETE CASCADE,
  token_hash CHAR(64) NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registration_status_tokens_expiry_idx
  ON registration_status_tokens (expires_at);

-- Retains only a non-identifying rejection record after the account is purged.
CREATE TABLE IF NOT EXISTS registration_rejection_archive (
  id BIGSERIAL PRIMARY KEY,
  category VARCHAR(20) NOT NULL CHECK (category IN ('CONQUISTADOR','GUIA_MAYOR')),
  reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
  rejected_at TIMESTAMPTZ NOT NULL,
  archived_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registration_rejection_archive_date_idx
  ON registration_rejection_archive (rejected_at DESC);
