-- Temporary transfer of administrative duties while an appointment is under review.
CREATE TABLE IF NOT EXISTS administrative_acting_delegations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  suspended_appointment_id UUID NOT NULL REFERENCES administrative_appointments(id) ON DELETE RESTRICT,
  acting_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  acting_appointment_id UUID NOT NULL REFERENCES administrative_appointments(id) ON DELETE RESTRICT,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  status VARCHAR(12) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','ENDED')),
  reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
  started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  ended_at TIMESTAMPTZ,
  CHECK ((status='ENDED') = (ended_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS administrative_acting_one_active_per_suspended_appointment
  ON administrative_acting_delegations(suspended_appointment_id) WHERE status='ACTIVE';
CREATE INDEX IF NOT EXISTS administrative_acting_active_user_idx
  ON administrative_acting_delegations(acting_user_id,organization_id) WHERE status='ACTIVE';

CREATE OR REPLACE FUNCTION validate_administrative_acting_delegation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  target_org UUID;
  target_parent UUID;
  target_status VARCHAR(24);
  acting_org UUID;
  target_type VARCHAR(24);
  expected_role VARCHAR(32);
BEGIN
  SELECT a.organization_id,a.status,o.parent_organization_id,o.organization_type
    INTO target_org,target_status,target_parent,target_type
    FROM administrative_appointments a
    JOIN organizations o ON o.id=a.organization_id
   WHERE a.id=NEW.suspended_appointment_id
   FOR KEY SHARE OF a,o;
  IF NOT FOUND OR target_status <> 'IN_REVIEW' THEN
    RAISE EXCEPTION 'Acting delegation requires an appointment under review';
  END IF;

  expected_role := CASE target_type
    WHEN 'UNION' THEN 'DIVISION_ADMIN'
    WHEN 'ASSOCIATION' THEN 'UNION_ADMIN'
    WHEN 'MISSION' THEN 'UNION_ADMIN'
    WHEN 'DELEGATION' THEN 'UNION_ADMIN'
    WHEN 'DISTRICT_ZONE' THEN 'ASSOCIATION_ADMIN'
    WHEN 'CLUB' THEN 'DISTRICT_ZONE_ADMIN'
    ELSE NULL
  END;
  IF expected_role IS NULL OR target_parent IS NULL THEN
    RAISE EXCEPTION 'No immediate superior role exists for this acting delegation';
  END IF;

  SELECT organization_id INTO acting_org
    FROM administrative_appointments
   WHERE id=NEW.acting_appointment_id
     AND user_id=NEW.acting_user_id
     AND administrative_role=expected_role
     AND status='ACTIVE';
  IF NOT FOUND OR acting_org <> target_parent THEN
    RAISE EXCEPTION 'Acting user must be the active immediate superior';
  END IF;
  IF NEW.organization_id <> target_org THEN
    RAISE EXCEPTION 'Acting delegation scope must match the reviewed appointment';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS administrative_acting_delegation_guard ON administrative_acting_delegations;
CREATE TRIGGER administrative_acting_delegation_guard
BEFORE INSERT OR UPDATE OF suspended_appointment_id,acting_user_id,acting_appointment_id,organization_id
ON administrative_acting_delegations
FOR EACH ROW EXECUTE FUNCTION validate_administrative_acting_delegation();
