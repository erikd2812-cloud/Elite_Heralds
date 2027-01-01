-- Complete administrative appointment lifecycle and removal-request integrity.
CREATE TABLE IF NOT EXISTS administrative_appointment_removal_requests (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  appointment_id UUID NOT NULL REFERENCES administrative_appointments(id) ON DELETE RESTRICT,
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
CREATE UNIQUE INDEX IF NOT EXISTS administrative_appointment_one_pending_removal
  ON administrative_appointment_removal_requests (appointment_id)
  WHERE status='PENDING';
CREATE INDEX IF NOT EXISTS administrative_appointment_removal_queue_idx
  ON administrative_appointment_removal_requests (status, requested_at);

CREATE UNIQUE INDEX IF NOT EXISTS administrative_appointment_one_pending_per_user
  ON administrative_appointments (user_id)
  WHERE status='PENDING_APPROVAL';
CREATE UNIQUE INDEX IF NOT EXISTS administrative_appointment_one_pending_primary_per_org
  ON administrative_appointments (organization_id)
  WHERE status='PENDING_APPROVAL' AND administrative_role <> 'CLUB_SECONDARY_AUTHORITY';
CREATE UNIQUE INDEX IF NOT EXISTS administrative_appointment_one_pending_secondary_per_club
  ON administrative_appointments (organization_id)
  WHERE status='PENDING_APPROVAL' AND administrative_role='CLUB_SECONDARY_AUTHORITY';

CREATE OR REPLACE FUNCTION validate_appointment_removal_target()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM administrative_appointments
     WHERE id=NEW.appointment_id AND status IN ('ACTIVE','IN_REVIEW','SUSPENDED')
  ) THEN
    RAISE EXCEPTION 'Removal request must reference a current administrative appointment';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS administrative_appointment_removal_target_guard
  ON administrative_appointment_removal_requests;
CREATE TRIGGER administrative_appointment_removal_target_guard
BEFORE INSERT OR UPDATE OF appointment_id
ON administrative_appointment_removal_requests
FOR EACH ROW EXECUTE FUNCTION validate_appointment_removal_target();
