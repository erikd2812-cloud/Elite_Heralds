-- The platform has exactly one global administrator. Transfer is an explicit update,
-- while deleting the current authority is blocked by the RESTRICT foreign key.
CREATE TABLE IF NOT EXISTS platform_authority (
  singleton SMALLINT PRIMARY KEY DEFAULT 1 CHECK (singleton = 1),
  user_id UUID NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
  appointed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  appointed_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL
);

CREATE OR REPLACE FUNCTION validate_platform_authority_account()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
  account_state VARCHAR(20);
BEGIN
  SELECT account_status INTO account_state
    FROM users
   WHERE id = NEW.user_id
   FOR KEY SHARE;

  IF NOT FOUND OR account_state <> 'ACTIVE' THEN
    RAISE EXCEPTION 'Platform authority must belong to an active user';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS platform_authority_account_guard ON platform_authority;
CREATE TRIGGER platform_authority_account_guard
BEFORE INSERT OR UPDATE OF user_id
ON platform_authority
FOR EACH ROW EXECUTE FUNCTION validate_platform_authority_account();

CREATE OR REPLACE FUNCTION prevent_platform_authority_deactivation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.account_status <> 'ACTIVE'
     AND EXISTS (SELECT 1 FROM platform_authority WHERE user_id = OLD.id) THEN
    RAISE EXCEPTION 'The platform administrator must be transferred before deactivation';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS users_platform_authority_guard ON users;
CREATE TRIGGER users_platform_authority_guard
BEFORE UPDATE OF account_status
ON users
FOR EACH ROW EXECUTE FUNCTION prevent_platform_authority_deactivation();
