-- An owner provisions a one-time destination and independent key pins.
-- Only synthetic transcript-v1 bundles are supported in this profile.
CREATE TABLE delivery_slot (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    source_pin text NOT NULL CHECK (length(source_pin) = 44),
    target_pin text NOT NULL CHECK (length(target_pin) = 44),
    lock_marker boolean NOT NULL DEFAULT false CHECK (NOT lock_marker),
    enabled boolean NOT NULL DEFAULT true,
    CHECK (source_pin <> target_pin)
);

CREATE TABLE delivery_grant (
    slot_id uuid NOT NULL REFERENCES delivery_slot(id),
    relationship_id uuid NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL,
    action text NOT NULL CHECK (action IN ('publish','consume')),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    lock_marker boolean NOT NULL DEFAULT false CHECK (NOT lock_marker),
    PRIMARY KEY (slot_id, relationship_id, issuer, subject, client_id, action)
);

CREATE TABLE delivery (
    slot_id uuid PRIMARY KEY REFERENCES delivery_slot(id),
    transcript bytea NOT NULL CHECK (octet_length(transcript) BETWEEN 1 AND 524288),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Local operational evidence only. No raw tokens, key material or request bodies.
CREATE TABLE delivery_event (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    slot_id uuid NOT NULL,
    project_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    relationship_id uuid NOT NULL,
    issuer text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL,
    action text NOT NULL,
    outcome integer NOT NULL
);
