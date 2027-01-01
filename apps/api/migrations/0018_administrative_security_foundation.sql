-- Administrative security foundation: scoped AP grants, immutable audit, and suspension review.
CREATE TABLE IF NOT EXISTS administrative_permission_grants (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  administrator_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  permission_domain VARCHAR(24) NOT NULL CHECK (permission_domain IN (
    'PERSONAL_DATA','ORGANIZATIONS','ACCREDITATIONS','HISTORY','STATISTICS','ADMINISTRATION'
  )),
  permission_mode VARCHAR(8) NOT NULL CHECK (permission_mode IN ('READ','WRITE')),
  category_scope VARCHAR(20) CHECK (category_scope IS NULL OR category_scope IN ('CONQUISTADOR','GUIA_MAYOR')),
  granted_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at TIMESTAMPTZ,
  revoked_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  revocation_reason TEXT,
  CHECK ((revoked_at IS NULL) = (revoked_by_user_id IS NULL)),
  CHECK (revoked_at IS NULL OR length(trim(coalesce(revocation_reason,''))) >= 10)
);
CREATE UNIQUE INDEX IF NOT EXISTS administrative_permission_grants_unique_active
  ON administrative_permission_grants (
    administrator_user_id, organization_id, permission_domain, permission_mode,
    coalesce(category_scope, '')
  ) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS administrative_permission_grants_lookup_idx
  ON administrative_permission_grants (administrator_user_id, organization_id, permission_domain, permission_mode)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS administrative_suspension_reviews (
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
CREATE UNIQUE INDEX IF NOT EXISTS administrative_suspension_one_pending_per_appointment
  ON administrative_suspension_reviews (appointment_id) WHERE status='PENDING';
CREATE INDEX IF NOT EXISTS administrative_suspension_reviews_queue_idx
  ON administrative_suspension_reviews (status, requested_at);

CREATE TABLE IF NOT EXISTS administrative_audit_events (
  id BIGSERIAL PRIMARY KEY,
  actor_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  target_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
  event_key VARCHAR(80) NOT NULL,
  permission_domain VARCHAR(24) CHECK (permission_domain IS NULL OR permission_domain IN (
    'PERSONAL_DATA','ORGANIZATIONS','ACCREDITATIONS','HISTORY','STATISTICS','ADMINISTRATION'
  )),
  reason TEXT,
  before_state JSONB,
  after_state JSONB,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS administrative_audit_events_time_idx
  ON administrative_audit_events (occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS administrative_audit_events_actor_idx
  ON administrative_audit_events (actor_user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS administrative_audit_events_target_idx
  ON administrative_audit_events (target_user_id, occurred_at DESC);

CREATE OR REPLACE FUNCTION prevent_administrative_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'Administrative audit events are append-only';
END;
$$;
DROP TRIGGER IF EXISTS administrative_audit_immutable_guard ON administrative_audit_events;
CREATE TRIGGER administrative_audit_immutable_guard
BEFORE UPDATE OR DELETE ON administrative_audit_events
FOR EACH ROW EXECUTE FUNCTION prevent_administrative_audit_mutation();

CREATE OR REPLACE FUNCTION validate_administrative_permission_grant()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
  active_role VARCHAR(32);
  target_org_type VARCHAR(24);
BEGIN
  IF NEW.revoked_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  SELECT organization_type INTO target_org_type
    FROM organizations WHERE id=NEW.organization_id AND status='ACTIVE';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Permission scope must be an active organization';
  END IF;
  SELECT administrative_role INTO active_role
    FROM administrative_appointments
   WHERE user_id=NEW.administrator_user_id
     AND organization_id=NEW.organization_id
     AND status='ACTIVE'
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Permission recipient must hold an active appointment in the exact scope';
  END IF;
  IF NOT (
    (active_role='DIVISION_ADMIN' AND target_org_type='DIVISION') OR
    (active_role='UNION_ADMIN' AND target_org_type='UNION') OR
    (active_role='ASSOCIATION_ADMIN' AND target_org_type IN ('ASSOCIATION','MISSION','DELEGATION')) OR
    (active_role='DISTRICT_ZONE_ADMIN' AND target_org_type='DISTRICT_ZONE') OR
    (active_role IN ('CLUB_ADMIN','CLUB_SECONDARY_AUTHORITY') AND target_org_type='CLUB')
  ) THEN
    RAISE EXCEPTION 'Permission scope is incompatible with the administrator appointment';
  END IF;
  IF NEW.granted_by_user_id IS NULL OR NOT EXISTS (
    SELECT 1 FROM platform_authority WHERE user_id=NEW.granted_by_user_id
  ) THEN
    RAISE EXCEPTION 'Only the platform administrator may grant scoped permissions';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS administrative_permission_grant_guard ON administrative_permission_grants;
CREATE TRIGGER administrative_permission_grant_guard
BEFORE INSERT OR UPDATE OF administrator_user_id, organization_id, permission_domain,
  permission_mode, category_scope, granted_by_user_id, revoked_at
ON administrative_permission_grants
FOR EACH ROW EXECUTE FUNCTION validate_administrative_permission_grant();

CREATE OR REPLACE FUNCTION validate_suspension_review_target()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM administrative_appointments
     WHERE id=NEW.appointment_id AND status IN ('ACTIVE','IN_REVIEW','SUSPENDED')
  ) THEN
    RAISE EXCEPTION 'Suspension review must reference a current administrative appointment';
  END IF;
  RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS administrative_suspension_target_guard ON administrative_suspension_reviews;
CREATE TRIGGER administrative_suspension_target_guard
BEFORE INSERT OR UPDATE OF appointment_id
ON administrative_suspension_reviews
FOR EACH ROW EXECUTE FUNCTION validate_suspension_review_target();
