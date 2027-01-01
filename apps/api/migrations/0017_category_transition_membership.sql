CREATE OR REPLACE FUNCTION sync_user_category(p_user_id UUID)
RETURNS VARCHAR(20)
LANGUAGE plpgsql
AS $$
DECLARE
  v_previous VARCHAR(20);
  v_current VARCHAR(20);
  v_birth_date DATE;
BEGIN
  SELECT category, birth_date
    INTO v_previous, v_birth_date
    FROM users
   WHERE id = p_user_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RETURN NULL;
  END IF;

  IF EXTRACT(YEAR FROM age((now() AT TIME ZONE 'UTC')::date, v_birth_date)) >= 16 THEN
    v_current := 'GUIA_MAYOR';
  ELSE
    v_current := 'CONQUISTADOR';
  END IF;

  IF v_previous IS DISTINCT FROM v_current THEN
    UPDATE users SET category = v_current, updated_at = now() WHERE id = p_user_id;
    INSERT INTO user_category_history (user_id, previous_category, new_category, change_source)
    VALUES (p_user_id, v_previous, v_current, 'DATE_OF_BIRTH');

    -- A natural transition at age 16 preserves the Club relationship as service.
    IF v_current = 'GUIA_MAYOR' THEN
      UPDATE organization_memberships
         SET membership_type = 'SERVES'
       WHERE user_id = p_user_id
         AND status = 'ACTIVE'
         AND membership_type = 'MEMBER';
    END IF;
  END IF;

  RETURN v_current;
END;
$$;
