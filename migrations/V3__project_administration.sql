-- Owner relationships and invitation targets are immutable. Removing access
-- closes that path without modifying independently granted relationships.
CREATE TABLE organization_owner (
    organization_id uuid PRIMARY KEY REFERENCES organization(id),
    membership_id uuid NOT NULL UNIQUE REFERENCES membership(id)
);
CREATE TABLE organization_invite (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organization(id),
    issuer text NOT NULL,
    subject uuid NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
    accepted_by uuid REFERENCES membership(id),
    revoked_at timestamptz
);
CREATE TABLE project (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organization_owner(organization_id),
    name text NOT NULL,
    archived_at timestamptz
);
CREATE TABLE project_environment (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES project(id),
    name text NOT NULL,
    owner_device uuid NOT NULL REFERENCES member_device(id),
    seed jsonb,
    UNIQUE(project_id, name)
);
CREATE TABLE project_invite (
    id uuid PRIMARY KEY,
    environment_id uuid NOT NULL REFERENCES project_environment(id),
    issuer text NOT NULL,
    subject uuid NOT NULL,
    organization_id uuid REFERENCES organization(id),
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
    recipient uuid REFERENCES membership(id),
    device uuid,
    FOREIGN KEY (recipient,device) REFERENCES member_device(membership_id,id),
    state text NOT NULL DEFAULT 'invited' CHECK (state IN
      ('invited','accepted','verified','approved','provisioned','active','revoked')),
    verification jsonb,
    approval jsonb,
    provision jsonb,
    acknowledgment jsonb,
    CHECK ((recipient IS NULL) = (device IS NULL))
);
CREATE INDEX invite_addressee ON project_invite (issuer, subject);
CREATE TABLE administration_event (
    sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    issuer text NOT NULL,
    subject text NOT NULL,
    membership_id uuid REFERENCES membership(id),
    device_id uuid REFERENCES member_device(id),
    action text NOT NULL,
    resource_id uuid NOT NULL
);
