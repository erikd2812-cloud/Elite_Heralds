CREATE TABLE IF NOT EXISTS platform_authority_history (
  id BIGSERIAL PRIMARY KEY,
  previous_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  new_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  transferred_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
  transferred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (previous_user_id IS DISTINCT FROM new_user_id)
);

CREATE INDEX IF NOT EXISTS platform_authority_history_date_idx
  ON platform_authority_history (transferred_at DESC);
