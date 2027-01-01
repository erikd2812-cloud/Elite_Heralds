-- Preserve append-only audit facts while allowing FK-driven identity anonymization
-- when a user or organization is deleted. Direct UPDATE/DELETE remains forbidden.
CREATE OR REPLACE FUNCTION prevent_administrative_audit_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP='UPDATE'
     AND pg_trigger_depth() > 1
     AND ROW(
       NEW.event_key,NEW.permission_domain,NEW.reason,
       NEW.before_state,NEW.after_state,NEW.occurred_at
     ) IS NOT DISTINCT FROM ROW(
       OLD.event_key,OLD.permission_domain,OLD.reason,
       OLD.before_state,OLD.after_state,OLD.occurred_at
     )
     AND (NEW.actor_user_id IS NULL OR NEW.actor_user_id IS NOT DISTINCT FROM OLD.actor_user_id)
     AND (NEW.target_user_id IS NULL OR NEW.target_user_id IS NOT DISTINCT FROM OLD.target_user_id)
     AND (NEW.organization_id IS NULL OR NEW.organization_id IS NOT DISTINCT FROM OLD.organization_id)
  THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'Administrative audit events are append-only; only referential anonymization is permitted';
END;
$$;
