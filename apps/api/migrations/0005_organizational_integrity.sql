-- Strengthen organizational invariants and preserve deletion semantics.
-- This migration adds database-enforced rules; application authorization remains mandatory.

CREATE OR REPLACE FUNCTION validate_organization_hierarchy()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  parent_type VARCHAR(24);
  creates_cycle BOOLEAN;
BEGIN
  -- Serialize hierarchy changes so concurrent re-parenting cannot create a cycle.
  PERFORM pg_advisory_xact_lock(741902632);

  IF NEW.parent_organization_id IS NULL THEN
    IF NEW.organization_type <> 'DIVISION' AND NEW.status <> 'PROVISIONAL' THEN
      RAISE EXCEPTION 'Only a division or a provisional organization may lack a parent';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.parent_organization_id = NEW.id THEN
    RAISE EXCEPTION 'An organization cannot be its own parent';
  END IF;

  SELECT organization_type INTO parent_type
    FROM organizations
   WHERE id = NEW.parent_organization_id
   FOR KEY SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent organization does not exist';
  END IF;

  IF NOT (
    (NEW.organization_type = 'UNION' AND parent_type = 'DIVISION') OR
    (NEW.organization_type IN ('ASSOCIATION','MISSION','DELEGATION') AND parent_type = 'UNION') OR
    (NEW.organization_type = 'DISTRICT_ZONE' AND parent_type IN ('ASSOCIATION','MISSION','DELEGATION')) OR
    (NEW.organization_type = 'CLUB' AND parent_type = 'DISTRICT_ZONE')
  ) THEN
    RAISE EXCEPTION 'Invalid parent type % for organization type %', parent_type, NEW.organization_type;
  END IF;

  WITH RECURSIVE ancestors(id, parent_organization_id, path) AS (
    SELECT id, parent_organization_id, ARRAY[id]
      FROM organizations
     WHERE id = NEW.parent_organization_id
    UNION ALL
    SELECT parent.id, parent.parent_organization_id, ancestors.path || parent.id
      FROM organizations parent
      JOIN ancestors ON parent.id = ancestors.parent_organization_id
     WHERE NOT parent.id = ANY(ancestors.path)
  )
  SELECT EXISTS (SELECT 1 FROM ancestors WHERE id = NEW.id)
    INTO creates_cycle;

  IF creates_cycle THEN
    RAISE EXCEPTION 'Organization hierarchy cannot contain a cycle';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION validate_membership_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  member_category VARCHAR(20);
  org_type VARCHAR(24);
BEGIN
  SELECT category INTO member_category FROM users WHERE id = NEW.user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Membership user does not exist';
  END IF;

  SELECT organization_type INTO org_type FROM organizations WHERE id = NEW.organization_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Membership organization does not exist';
  END IF;

  IF org_type <> 'CLUB' THEN
    RAISE EXCEPTION 'Club membership and service records must reference a club';
  END IF;

  IF NEW.membership_type = 'MEMBER' AND member_category <> 'CONQUISTADOR' THEN
    RAISE EXCEPTION 'Primary club membership is reserved for Conquistadores';
  END IF;

  IF NEW.membership_type = 'SERVES' AND member_category <> 'GUIA_MAYOR' THEN
    RAISE EXCEPTION 'Club service membership is reserved for Guías Mayores';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS organization_memberships_scope_guard ON organization_memberships;
CREATE TRIGGER organization_memberships_scope_guard
BEFORE INSERT OR UPDATE OF user_id, organization_id, membership_type
ON organization_memberships
FOR EACH ROW EXECUTE FUNCTION validate_membership_scope();

CREATE OR REPLACE FUNCTION validate_appointment_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  org_type VARCHAR(24);
BEGIN
  SELECT organization_type INTO org_type
    FROM organizations
   WHERE id = NEW.organization_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Appointment organization does not exist';
  END IF;

  IF NOT (
    (NEW.administrative_role = 'DIVISION_ADMIN' AND org_type = 'DIVISION') OR
    (NEW.administrative_role = 'UNION_ADMIN' AND org_type = 'UNION') OR
    (NEW.administrative_role = 'ASSOCIATION_ADMIN' AND org_type IN ('ASSOCIATION','MISSION','DELEGATION')) OR
    (NEW.administrative_role = 'DISTRICT_ZONE_ADMIN' AND org_type = 'DISTRICT_ZONE') OR
    (NEW.administrative_role IN ('CLUB_ADMIN','CLUB_SECONDARY_AUTHORITY') AND org_type = 'CLUB')
  ) THEN
    RAISE EXCEPTION 'Administrative role % is incompatible with organization type %',
      NEW.administrative_role, org_type;
  END IF;

  IF NEW.status = 'ACTIVE' AND (NEW.approved_by_user_id IS NULL OR NEW.approved_at IS NULL) THEN
    RAISE EXCEPTION 'An active appointment must have an approving authority and approval timestamp';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS administrative_appointments_scope_guard ON administrative_appointments;
CREATE TRIGGER administrative_appointments_scope_guard
BEFORE INSERT OR UPDATE OF organization_id, administrative_role, status, approved_by_user_id, approved_at
ON administrative_appointments
FOR EACH ROW EXECUTE FUNCTION validate_appointment_scope();

-- A deleted user must not be retained indirectly by a decision record.
ALTER TABLE registration_application_decisions
  ALTER COLUMN decided_by_user_id DROP NOT NULL;

ALTER TABLE registration_application_decisions
  DROP CONSTRAINT IF EXISTS registration_application_decisions_decided_by_user_id_fkey;

ALTER TABLE registration_application_decisions
  ADD CONSTRAINT registration_application_decisions_decided_by_user_id_fkey
  FOREIGN KEY (decided_by_user_id) REFERENCES users(id) ON DELETE SET NULL;

-- Prevent duplicate declarations of the same club within one application.
CREATE UNIQUE INDEX IF NOT EXISTS registration_club_declarations_unique_name
  ON registration_club_declarations (application_id, lower(trim(declared_club_name)));
