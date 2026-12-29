-- An append-only policy history. NULL set_id is the environment baseline.
CREATE TABLE change_policy (
    version bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    set_id uuid REFERENCES config_set(id),
    mode text NOT NULL CHECK (mode IN ('immediate','commit','approval')),
    approvals integer NOT NULL CHECK (approvals BETWEEN 0 AND 12),
    internal_min integer NOT NULL CHECK (internal_min BETWEEN 0 AND approvals),
    actor uuid NOT NULL REFERENCES member_device(id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX policy_scope ON change_policy(environment_id,set_id,version DESC);
CREATE TABLE change_reviewer (
    id uuid PRIMARY KEY,
    invitation uuid NOT NULL REFERENCES project_invite(id),
    code text NOT NULL,
    mandate jsonb NOT NULL,
    removed_at timestamptz
);
CREATE UNIQUE INDEX one_reviewer ON change_reviewer(invitation) WHERE removed_at IS NULL;

CREATE TABLE config_change (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    target uuid NOT NULL REFERENCES config_set(id),
    author uuid NOT NULL REFERENCES member_device(id),
    proposal uuid REFERENCES config_proposal(id),
    digest text NOT NULL UNIQUE,
    stamp text NOT NULL,
    body jsonb NOT NULL,
    requirements jsonb NOT NULL,
    state text NOT NULL CHECK (state IN ('pending','published','rejected','cancelled','stale')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX changes_by_project ON config_change(project_id,author,state);
CREATE TABLE change_vote (
    change_id uuid NOT NULL REFERENCES config_change(id),
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    issuer text NOT NULL,
    subject uuid NOT NULL,
    invitation uuid NOT NULL REFERENCES project_invite(id),
    decision text NOT NULL CHECK (decision IN ('approve','reject')),
    signature jsonb NOT NULL,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (change_id,environment_id,issuer,subject)
);
