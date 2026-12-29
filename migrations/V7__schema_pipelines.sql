-- Owner-sealed repository baseline and aggregate readiness for one pipeline.
CREATE TABLE schema_pipeline (
    id uuid PRIMARY KEY,
    set_id uuid NOT NULL,
    revision integer NOT NULL,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    issuer text NOT NULL,
    client_id text NOT NULL,
    subject uuid NOT NULL,
    machine jsonb NOT NULL,
    packet jsonb NOT NULL,
    receipt text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '7 days',
    revoked_at timestamptz,
    FOREIGN KEY (set_id, revision) REFERENCES config_revision(set_id,revision)
);
CREATE UNIQUE INDEX one_schema_pipeline ON schema_pipeline(set_id,environment_id,issuer,client_id,subject)
    WHERE revoked_at IS NULL;

CREATE TABLE schema_submission (
    id uuid PRIMARY KEY,
    pipeline_id uuid NOT NULL REFERENCES schema_pipeline(id),
    build text NOT NULL,
    packet jsonb NOT NULL,
    receipt text NOT NULL UNIQUE,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX pipeline_submissions ON schema_submission(pipeline_id,received_at DESC);
