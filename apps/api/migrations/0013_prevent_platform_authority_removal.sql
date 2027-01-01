CREATE OR REPLACE FUNCTION prevent_platform_authority_removal()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'Platform authority cannot be removed; transfer it to a successor instead';
END;
$$;

DROP TRIGGER IF EXISTS platform_authority_removal_guard ON platform_authority;
CREATE TRIGGER platform_authority_removal_guard
BEFORE DELETE ON platform_authority
FOR EACH ROW EXECUTE FUNCTION prevent_platform_authority_removal();
