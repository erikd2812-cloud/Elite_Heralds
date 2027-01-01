-- Pending applicants must retain access to their status while no decision deadline exists.
ALTER TABLE registration_status_tokens
  ALTER COLUMN expires_at DROP NOT NULL;

UPDATE registration_status_tokens t
   SET expires_at = NULL
  FROM registration_applications a
 WHERE a.id = t.application_id
   AND a.status = 'PENDING';
