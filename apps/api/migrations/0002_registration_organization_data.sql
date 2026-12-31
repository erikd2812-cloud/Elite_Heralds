ALTER TABLE registration_applications
  ALTER COLUMN declared_club_name DROP NOT NULL,
  ALTER COLUMN declared_club_location DROP NOT NULL,
  ADD COLUMN IF NOT EXISTS residence_city VARCHAR(120),
  ADD COLUMN IF NOT EXISTS residence_region VARCHAR(120);

CREATE TABLE IF NOT EXISTS registration_club_declarations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id UUID NOT NULL REFERENCES registration_applications(id) ON DELETE CASCADE,
  declared_club_name VARCHAR(160) NOT NULL,
  declared_club_location VARCHAR(160),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS registration_club_declarations_application_idx
  ON registration_club_declarations (application_id);
