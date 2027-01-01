-- Account deletion anonymizes actor/target references and redacts profile values
-- from audit snapshots, while preserving non-identifying event metadata.
CREATE OR REPLACE FUNCTION prevent_administrative_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='UPDATE'
     AND pg_trigger_depth()>1
     AND ROW(
       NEW.event_key,NEW.permission_domain,NEW.reason,NEW.occurred_at
     ) IS NOT DISTINCT FROM ROW(
       OLD.event_key,OLD.permission_domain,OLD.reason,OLD.occurred_at
     )
     AND (NEW.actor_user_id IS NULL OR NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id)
     AND (NEW.target_user_id IS NULL OR NEW.target_user_id IS NOT DISTINCT FROM OLD.target_user_id)
     AND (NEW.organization_id IS NULL OR NEW.organization_id IS NOT DISTINCT FROM OLD.organization_id)
     AND (
       NEW.before_state IS NOT DISTINCT FROM OLD.before_state
       OR NEW.before_state='{"redacted":true}'::jsonb
     )
     AND (
       NEW.after_state IS NOT DISTINCT FROM OLD.after_state
       OR NEW.after_state='{"redacted":true}'::jsonb
     )
  THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Administrative audit events are append-only; only referential anonymization is permitted';
END;
$$;

CREATE OR REPLACE FUNCTION redact_deleted_user_administrative_audit()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  UPDATE administrative_audit_events
     SET actor_user_id=CASE WHEN actor_user_id=OLD.id THEN NULL ELSE actor_user_id END,
         target_user_id=CASE WHEN target_user_id=OLD.id THEN NULL ELSE target_user_id END,
         before_state=CASE WHEN target_user_id=OLD.id THEN '{"redacted":true}'::jsonb ELSE before_state END,
         after_state=CASE WHEN target_user_id=OLD.id THEN '{"redacted":true}'::jsonb ELSE after_state END
   WHERE actor_user_id=OLD.id OR target_user_id=OLD.id;
  RETURN OLD;
END;
$$;
DROP TRIGGER IF EXISTS users_redact_administrative_audit ON users;
CREATE TRIGGER users_redact_administrative_audit
BEFORE DELETE ON users
FOR EACH ROW EXECUTE FUNCTION redact_deleted_user_administrative_audit();
