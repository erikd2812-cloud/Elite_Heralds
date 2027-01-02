-- Autorizacion del padre, madre o tutor para menores de 18 anos.
-- Sin ella, una cuenta de menor no puede pasar de verificacion de correo a activa.
CREATE TABLE IF NOT EXISTS guardian_authorizations (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  guardian_email VARCHAR(254) NOT NULL,
  token_hash CHAR(64) NOT NULL UNIQUE,
  notice_version VARCHAR(20) NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ,
  withdrawn_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION require_guardian_authorization() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.account_status = 'PENDING_VERIFICATION' AND NEW.account_status = 'ACTIVE'
     AND NEW.birth_date > (CURRENT_DATE - INTERVAL '18 years')::date
     AND NOT EXISTS (SELECT 1 FROM guardian_authorizations g
                      WHERE g.user_id = NEW.id AND g.accepted_at IS NOT NULL AND g.withdrawn_at IS NULL) THEN
    RAISE EXCEPTION 'GUARDIAN_AUTHORIZATION_REQUIRED' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS users_guardian_authorization_guard ON users;
CREATE TRIGGER users_guardian_authorization_guard
BEFORE UPDATE OF account_status ON users
FOR EACH ROW EXECUTE FUNCTION require_guardian_authorization();
