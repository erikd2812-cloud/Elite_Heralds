-- Core organizational model. Registration declarations remain provisional until reviewed.
CREATE TABLE IF NOT EXISTS organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  parent_organization_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
  organization_type VARCHAR(24) NOT NULL CHECK (organization_type IN (
    'DIVISION','UNION','ASSOCIATION','MISSION','DELEGATION','DISTRICT_ZONE','CLUB'
  )),
  name VARCHAR(180) NOT NULL,
  country VARCHAR(100),
  city VARCHAR(120),
  region VARCHAR(120),
  status VARCHAR(24) NOT NULL DEFAULT 'PROVISIONAL'
    CHECK (status IN ('PROVISIONAL','PENDING_VALIDATION','ACTIVE','INACTIVE','MERGED')),
  merged_into_organization_id UUID REFERENCES organizations(id) ON DELETE RESTRICT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status = 'MERGED') = (merged_into_organization_id IS NOT NULL)),
  CHECK (merged_into_organization_id IS NULL OR merged_into_organization_id <> id)
);

CREATE INDEX IF NOT EXISTS organizations_parent_type_idx
  ON organizations (parent_organization_id, organization_type, status);
CREATE INDEX IF NOT EXISTS organizations_name_search_idx
  ON organizations (lower(name));

CREATE OR REPLACE FUNCTION validate_organization_hierarchy()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  parent_type VARCHAR(24);
BEGIN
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

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS organizations_hierarchy_guard ON organizations;
CREATE TRIGGER organizations_hierarchy_guard
BEFORE INSERT OR UPDATE OF parent_organization_id, organization_type, status
ON organizations
FOR EACH ROW EXECUTE FUNCTION validate_organization_hierarchy();

CREATE TABLE IF NOT EXISTS organization_memberships (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  membership_type VARCHAR(20) NOT NULL CHECK (membership_type IN ('MEMBER','SERVES')),
  status VARCHAR(16) NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING','ACTIVE','ENDED')),
  started_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
  CHECK (started_at IS NULL OR ended_at IS NULL OR ended_at >= started_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS one_active_primary_membership_per_user
  ON organization_memberships (user_id)
  WHERE membership_type = 'MEMBER' AND status = 'ACTIVE';
CREATE UNIQUE INDEX IF NOT EXISTS one_active_membership_per_org_user_type
  ON organization_memberships (user_id, organization_id, membership_type)
  WHERE status = 'ACTIVE';
CREATE INDEX IF NOT EXISTS organization_memberships_org_status_idx
  ON organization_memberships (organization_id, status);

CREATE TABLE IF NOT EXISTS administrative_appointments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
  administrative_role VARCHAR(32) NOT NULL CHECK (administrative_role IN (
    'DIVISION_ADMIN','UNION_ADMIN','ASSOCIATION_ADMIN',
    'DISTRICT_ZONE_ADMIN','CLUB_ADMIN','CLUB_SECONDARY_AUTHORITY'
  )),
  status VARCHAR(24) NOT NULL DEFAULT 'PENDING_APPROVAL'
    CHECK (status IN ('PENDING_APPROVAL','ACTIVE','IN_REVIEW','SUSPENDED','ENDED')),
  proposed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  approved_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  approved_at TIMESTAMPTZ,
  effective_at TIMESTAMPTZ,
  ended_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status = 'ENDED') = (ended_at IS NOT NULL)),
  CHECK (approved_at IS NULL OR approved_by_user_id IS NOT NULL)
);

CREATE UNIQUE INDEX IF NOT EXISTS one_active_admin_appointment_per_user
  ON administrative_appointments (user_id)
  WHERE status IN ('ACTIVE','IN_REVIEW','SUSPENDED');
CREATE UNIQUE INDEX IF NOT EXISTS one_active_primary_admin_per_organization
  ON administrative_appointments (organization_id)
  WHERE status IN ('ACTIVE','IN_REVIEW','SUSPENDED')
    AND administrative_role <> 'CLUB_SECONDARY_AUTHORITY';
CREATE UNIQUE INDEX IF NOT EXISTS one_active_secondary_club_authority
  ON administrative_appointments (organization_id)
  WHERE status IN ('ACTIVE','IN_REVIEW','SUSPENDED')
    AND administrative_role = 'CLUB_SECONDARY_AUTHORITY';
CREATE INDEX IF NOT EXISTS administrative_appointments_org_status_idx
  ON administrative_appointments (organization_id, status);

ALTER TABLE registration_club_declarations
  ADD COLUMN IF NOT EXISTS organization_id UUID
  REFERENCES organizations(id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS registration_application_decisions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id UUID NOT NULL REFERENCES registration_applications(id) ON DELETE CASCADE,
  decision VARCHAR(12) NOT NULL CHECK (decision IN ('APPROVED','REJECTED')),
  decided_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  reason TEXT,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (decision <> 'REJECTED' OR length(trim(coalesce(reason, ''))) > 0)
);

CREATE INDEX IF NOT EXISTS registration_decisions_application_date_idx
  ON registration_application_decisions (application_id, decided_at DESC);
