-- Each deployment gets its own encrypted snapshot. Never store its cleartext inputs.
CREATE TABLE config_release (
    id uuid PRIMARY KEY,
    set_id uuid NOT NULL,
    revision integer NOT NULL,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    target_id uuid NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    subject uuid NOT NULL,
    workload jsonb NOT NULL,
    packet jsonb NOT NULL,
    receipt text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp() + interval '24 hours',
    revoked_at timestamptz,
    FOREIGN KEY (set_id, revision) REFERENCES config_revision(set_id,revision)
);
CREATE UNIQUE INDEX one_release_per_target ON config_release(set_id,environment_id,target_id)
    WHERE revoked_at IS NULL;

CREATE TABLE report_challenge (
    nonce uuid PRIMARY KEY,
    release_id uuid NOT NULL REFERENCES config_release(id),
    instance_id uuid NOT NULL,
    mode text NOT NULL CHECK (mode IN ('exit','environment')),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX release_challenges ON report_challenge(release_id);
CREATE TABLE workload_report (
    nonce uuid PRIMARY KEY REFERENCES report_challenge(nonce),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    packet jsonb NOT NULL
);

-- Authenticated client claims. This is separate from requests to read a view.
CREATE TABLE config_export (
    id uuid PRIMARY KEY,
    set_id uuid NOT NULL,
    revision integer NOT NULL,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    device_id uuid NOT NULL REFERENCES member_device(id),
    format text NOT NULL,
    reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (set_id, revision) REFERENCES config_revision(set_id,revision)
);
