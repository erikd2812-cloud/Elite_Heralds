ALTER TABLE notification_outbox
  ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE notification_outbox
  ALTER COLUMN user_id SET NOT NULL;

CREATE INDEX IF NOT EXISTS notification_outbox_user_idx
  ON notification_outbox (user_id, created_at DESC);
