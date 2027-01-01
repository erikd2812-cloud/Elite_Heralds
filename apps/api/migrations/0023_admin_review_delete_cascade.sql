-- Account deletion must remove all administrative workflow records attached
-- to the deleted user's appointment, without retaining identifying history.
ALTER TABLE administrative_suspension_reviews
  DROP CONSTRAINT IF EXISTS administrative_suspension_reviews_appointment_id_fkey;
ALTER TABLE administrative_suspension_reviews
  ADD CONSTRAINT administrative_suspension_reviews_appointment_id_fkey
  FOREIGN KEY (appointment_id) REFERENCES administrative_appointments(id) ON DELETE CASCADE;

ALTER TABLE administrative_appointment_removal_requests
  DROP CONSTRAINT IF EXISTS administrative_appointment_removal_requests_appointment_id_fkey;
ALTER TABLE administrative_appointment_removal_requests
  ADD CONSTRAINT administrative_appointment_removal_requests_appointment_id_fkey
  FOREIGN KEY (appointment_id) REFERENCES administrative_appointments(id) ON DELETE CASCADE;
