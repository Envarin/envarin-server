-- Older jobs lack independent evidence. Publish a new revision before use.
ALTER TABLE agent_job ADD COLUMN governance_proof jsonb;
