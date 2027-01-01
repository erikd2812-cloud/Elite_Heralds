-- A deleted grantor is anonymized without invalidating the permission record.
-- New grants still require a live Platform Administrator as grantor.
DO $$
DECLARE
  constraint_row RECORD;
BEGIN
  FOR constraint_row IN
    SELECT conname
      FROM pg_constraint
     WHERE conrelid='administrative_permission_grants'::regclass
       AND contype='c'
       AND pg_get_constraintdef(oid) LIKE '%revoked_at IS NULL%'
  LOOP
    EXECUTE format('ALTER TABLE administrative_permission_grants DROP CONSTRAINT %I',constraint_row.conname);
  END LOOP;
END;
$$;

ALTER TABLE administrative_permission_grants
  ADD CONSTRAINT administrative_permission_grants_revoker_consistency
  CHECK (revoked_at IS NOT NULL OR revoked_by_user_id IS NULL);

CREATE OR REPLACE FUNCTION validate_administrative_permission_grant()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.revoked_at IS NOT NULL THEN
    RETURN NEW;
  END IF;

  -- FK ON DELETE SET NULL may anonymize the former AP grantor. This is the
  -- only update exception; all permission-defining fields remain unchanged.
  IF TG_OP='UPDATE'
     AND pg_trigger_depth()>1
     AND OLD.granted_by_user_id IS NOT NULL
     AND NEW.granted_by_user_id IS NULL
     AND ROW(
       NEW.administrator_user_id,NEW.organization_id,NEW.permission_domain,
       NEW.permission_mode,NEW.category_scope,NEW.granted_at,NEW.revoked_at,
       NEW.revoked_by_user_id,NEW.revocation_reason
     ) IS NOT DISTINCT FROM ROW(
       OLD.administrator_user_id,OLD.organization_id,OLD.permission_domain,
       OLD.permission_mode,OLD.category_scope,OLD.granted_at,OLD.revoked_at,
       OLD.revoked_by_user_id,OLD.revocation_reason
     )
  THEN
    RETURN NEW;
  END IF;

  IF NEW.revoked_at IS NOT NULL THEN
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM organizations
     WHERE id=NEW.organization_id AND status='ACTIVE'
  ) THEN
    RAISE EXCEPTION 'Permission scope must be an active organization';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM administrative_appointments
     WHERE user_id=NEW.administrator_user_id
       AND organization_id=NEW.organization_id
       AND status='ACTIVE'
  ) THEN
    RAISE EXCEPTION 'Permission recipient must hold an active appointment in the exact scope';
  END IF;
  IF NEW.granted_by_user_id IS NULL OR NOT EXISTS (
    SELECT 1 FROM platform_authority WHERE user_id=NEW.granted_by_user_id
  ) THEN
    RAISE EXCEPTION 'Only the platform administrator may grant scoped permissions';
  END IF;
  RETURN NEW;
END;
$$;
