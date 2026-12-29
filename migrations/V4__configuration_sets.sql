-- Entry identifiers, labels, values and declarations are inside ciphertext.
CREATE TABLE config_set (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    holder uuid NOT NULL REFERENCES member_device(id),
    head integer NOT NULL CHECK (head > 0),
    digest text NOT NULL
);
CREATE TABLE config_revision (
    set_id uuid NOT NULL REFERENCES config_set(id),
    revision integer NOT NULL,
    packet jsonb NOT NULL,
    digest text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (set_id, revision)
);
CREATE TABLE config_grant (
    id uuid PRIMARY KEY,
    set_id uuid NOT NULL,
    revision integer NOT NULL,
    invitation uuid NOT NULL REFERENCES project_invite(id),
    rights text NOT NULL,
    packet jsonb NOT NULL,
    revoked_at timestamptz,
    FOREIGN KEY (set_id, revision) REFERENCES config_revision(set_id, revision)
);
CREATE UNIQUE INDEX one_live_view ON config_grant(set_id, invitation) WHERE revoked_at IS NULL;
CREATE TABLE config_proposal (
    id uuid PRIMARY KEY,
    grant_id uuid NOT NULL REFERENCES config_grant(id),
    kind text NOT NULL CHECK (kind IN ('config','secret')),
    packet jsonb NOT NULL,
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','applied','rejected')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX proposal_grant ON config_proposal(grant_id);
