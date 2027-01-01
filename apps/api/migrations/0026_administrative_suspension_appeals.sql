-- Suspended administrators may request a review by the Platform Administrator.
-- Multiple appeals are retained; a pending appeal does not lift the suspension.
CREATE TABLE IF NOT EXISTS administrative_suspension_appeals (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  appointment_id UUID NOT NULL REFERENCES administrative_appointments(id) ON DELETE CASCADE,
  requested_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  request_reason TEXT NOT NULL CHECK (length(trim(request_reason)) >= 10),
  status VARCHAR(12) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING','APPROVED','REJECTED','CANCELLED')),
  decided_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  decision_reason TEXT,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ,
  CHECK ((status IN ('APPROVED','REJECTED')) = (decided_at IS NOT NULL)),
  CHECK (status <> 'REJECTED' OR length(trim(coalesce(decision_reason,''))) >= 10)
);
CREATE INDEX IF NOT EXISTS administrative_suspension_appeals_queue_idx
  ON administrative_suspension_appeals(status,requested_at DESC);
CREATE INDEX IF NOT EXISTS administrative_suspension_appeals_appointment_idx
  ON administrative_suspension_appeals(appointment_id,requested_at DESC);
