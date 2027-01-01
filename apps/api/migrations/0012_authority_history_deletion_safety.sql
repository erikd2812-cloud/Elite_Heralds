ALTER TABLE platform_authority_history
  DROP CONSTRAINT IF EXISTS platform_authority_history_check;

ALTER TABLE platform_authority_history
  ADD CONSTRAINT platform_authority_history_distinct_parties_check
  CHECK (
    previous_user_id IS NULL
    OR new_user_id IS NULL
    OR previous_user_id <> new_user_id
  );
