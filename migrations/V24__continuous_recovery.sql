-- A NULL recovery_required flag represents a pre-V24 restore.
-- The active head and its recovery material commit together. Requests and
-- receipts are scope-bound, encrypted and invalidated by head replacement.
ALTER TABLE project ADD COLUMN recovery_required boolean DEFAULT false, ADD COLUMN continuity jsonb,
    ADD COLUMN recovery_request jsonb,
    ADD COLUMN recovery_exercise jsonb,
    ADD CONSTRAINT recovery_request_requires_coverage CHECK
      (recovery_request IS NULL OR continuity IS NOT NULL);
