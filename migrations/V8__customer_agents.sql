-- Jobs are created only alongside a published revision. Processing a newer
-- revision never requires deleting the signed evidence for an older one.
CREATE TABLE agent_job (
    id uuid NOT NULL,
    set_id uuid NOT NULL,
    revision integer NOT NULL,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    issuer text NOT NULL,
    client_id text NOT NULL,
    subject uuid NOT NULL,
    agent jsonb NOT NULL,
    machine jsonb,
    packet jsonb NOT NULL,
    receipt text NOT NULL UNIQUE,
    expires_at timestamptz NOT NULL,
    result jsonb,
    checked_at timestamptz,
    PRIMARY KEY (id,set_id,revision),
    FOREIGN KEY (set_id, revision) REFERENCES config_revision(set_id,revision),
    CHECK ((result IS NULL) = (checked_at IS NULL))
);
CREATE INDEX agent_revision ON agent_job(set_id,revision,environment_id);
CREATE UNIQUE INDEX one_agent_per_pipeline ON agent_job(set_id,revision,environment_id,
    (packet->'context'->>6),(packet->'context'->>7)) WHERE machine IS NOT NULL;
ALTER TABLE schema_pipeline ADD COLUMN authority text REFERENCES agent_job(receipt);

-- Delegated builds send two ciphertexts. Only the owner can read the preview.
ALTER TABLE schema_submission ADD COLUMN candidate jsonb,
    ADD COLUMN candidate_receipt text UNIQUE, ADD COLUMN preview jsonb,
    ADD CHECK ((candidate IS NULL) = (candidate_receipt IS NULL)),
    ADD CHECK (preview IS NULL OR candidate IS NOT NULL);
CREATE INDEX agent_pending ON schema_submission(pipeline_id,received_at)
    WHERE candidate IS NOT NULL AND preview IS NULL;
