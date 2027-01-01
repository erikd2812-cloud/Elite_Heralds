CREATE OR REPLACE FUNCTION prevent_email_change_collisions()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.pending_email IS NOT NULL AND EXISTS (
    SELECT 1 FROM users u
     WHERE u.id <> NEW.id
       AND lower(u.email) = lower(NEW.pending_email)
  ) THEN
    RAISE EXCEPTION 'Pending email is already in use';
  END IF;

  IF EXISTS (
    SELECT 1 FROM users u
     WHERE u.id <> NEW.id
       AND u.pending_email IS NOT NULL
       AND lower(u.pending_email) = lower(NEW.email)
  ) THEN
    RAISE EXCEPTION 'Email is reserved by another pending change';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS users_email_change_collision_guard ON users;
CREATE TRIGGER users_email_change_collision_guard
BEFORE INSERT OR UPDATE OF email,pending_email
ON users
FOR EACH ROW EXECUTE FUNCTION prevent_email_change_collisions();
