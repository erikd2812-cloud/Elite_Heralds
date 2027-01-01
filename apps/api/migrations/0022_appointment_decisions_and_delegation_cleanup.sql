-- Persist final appointment proposal decisions and keep temporary delegations
-- from blocking deletion of accounts or appointments that own those delegations.
ALTER TABLE administrative_acting_delegations
  DROP CONSTRAINT IF EXISTS administrative_acting_delegations_suspended_appointment_id_fkey,
  DROP CONSTRAINT IF EXISTS administrative_acting_delegations_acting_user_id_fkey,
  DROP CONSTRAINT IF EXISTS administrative_acting_delegations_acting_appointment_id_fkey;
ALTER TABLE administrative_acting_delegations
  ADD CONSTRAINT administrative_acting_delegations_suspended_appointment_id_fkey
    FOREIGN KEY (suspended_appointment_id) REFERENCES administrative_appointments(id) ON DELETE CASCADE,
  ADD CONSTRAINT administrative_acting_delegations_acting_user_id_fkey
    FOREIGN KEY (acting_user_id) REFERENCES users(id) ON DELETE CASCADE,
  ADD CONSTRAINT administrative_acting_delegations_acting_appointment_id_fkey
    FOREIGN KEY (acting_appointment_id) REFERENCES administrative_appointments(id) ON DELETE CASCADE;

CREATE TABLE IF NOT EXISTS administrative_appointment_proposal_decisions (
  appointment_id UUID PRIMARY KEY REFERENCES administrative_appointments(id) ON DELETE CASCADE,
  decision VARCHAR(8) NOT NULL CHECK (decision IN ('APPROVED','REJECTED')),
  decided_by_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
  reason TEXT NOT NULL CHECK (length(trim(reason)) >= 10),
  decided_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
