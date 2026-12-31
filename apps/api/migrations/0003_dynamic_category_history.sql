CREATE TABLE IF NOT EXISTS user_category_history (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  previous_category VARCHAR(20),
  new_category VARCHAR(20) NOT NULL CHECK (new_category IN ('CONQUISTADOR','GUIA_MAYOR')),
  change_source VARCHAR(30) NOT NULL CHECK (change_source IN ('REGISTRATION','DATE_OF_BIRTH','ADMINISTRATIVE_CORRECTION')),
  changed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS user_category_history_user_date_idx
  ON user_category_history (user_id, changed_at DESC);

INSERT INTO user_category_history (user_id, previous_category, new_category, change_source)
SELECT id, NULL, category, 'REGISTRATION'
FROM users u
WHERE NOT EXISTS (
  SELECT 1 FROM user_category_history h WHERE h.user_id = u.id
);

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
  END IF;

  RETURN v_current;
END;
$$;
