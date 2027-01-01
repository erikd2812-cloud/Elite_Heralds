ALTER TABLE users
  ADD COLUMN IF NOT EXISTS pending_email VARCHAR(254);

CREATE UNIQUE INDEX IF NOT EXISTS users_pending_email_unique
  ON users (lower(pending_email))
  WHERE pending_email IS NOT NULL;

CREATE TABLE IF NOT EXISTS user_profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  profile_photo_url TEXT,
  country VARCHAR(100),
  city VARCHAR(100),
  region VARCHAR(100),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS user_profile_change_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING','PARTIALLY_RESOLVED','RESOLVED','CANCELLED')),
  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  resolved_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS user_profile_change_items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  request_id UUID NOT NULL REFERENCES user_profile_change_requests(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  field_key VARCHAR(24) NOT NULL CHECK (field_key IN (
    'FULL_NAME','USERNAME','BIRTH_DATE','SEX','EMAIL','PHONE',
    'PROFILE_PHOTO','COUNTRY','CITY','REGION','CLUBS'
  )),
  requested_value JSONB NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING','APPROVED_PENDING_VERIFICATION','APPROVED','REJECTED','CANCELLED','SUPERSEDED')),
  rejection_reason TEXT,
  decided_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  decided_at TIMESTAMPTZ,
  CHECK (status <> 'REJECTED' OR (rejection_reason IS NOT NULL AND length(trim(rejection_reason)) >= 10))
);

CREATE UNIQUE INDEX IF NOT EXISTS one_pending_profile_change_per_user_field
  ON user_profile_change_items (user_id, field_key)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS profile_change_items_request_idx
  ON user_profile_change_items (request_id, status);
CREATE INDEX IF NOT EXISTS profile_change_requests_user_idx
  ON user_profile_change_requests (user_id, requested_at DESC);
