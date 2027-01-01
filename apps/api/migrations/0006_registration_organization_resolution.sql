-- Registration declarations can point to a candidate organization without granting membership.
ALTER TABLE registration_club_declarations
  ADD COLUMN IF NOT EXISTS resolution_status VARCHAR(24) NOT NULL DEFAULT 'PENDING_REVIEW',
  ADD COLUMN IF NOT EXISTS resolution_note TEXT;

ALTER TABLE registration_club_declarations
  DROP CONSTRAINT IF EXISTS registration_club_declarations_resolution_status_check;

ALTER TABLE registration_club_declarations
  ADD CONSTRAINT registration_club_declarations_resolution_status_check
  CHECK (resolution_status IN (
    'PENDING_REVIEW',
    'CANDIDATE_EXISTING',
    'CANDIDATE_PROVISIONAL',
    'PROVISIONAL_CREATED',
    'AMBIGUOUS'
  ));

-- A provisional club with the same normalized name, country and location is unique.
-- Null city is treated as an explicit "location not supplied" key.
CREATE UNIQUE INDEX IF NOT EXISTS organizations_provisional_club_identity_unique
  ON organizations (
    lower(trim(name)),
    lower(trim(coalesce(country, ''))),
    lower(trim(coalesce(city, '')))
  )
  WHERE organization_type = 'CLUB' AND status = 'PROVISIONAL';

CREATE INDEX IF NOT EXISTS registration_club_declarations_resolution_idx
  ON registration_club_declarations (resolution_status, created_at);
