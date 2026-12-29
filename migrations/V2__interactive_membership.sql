-- Product membership is independent of Keycloak group/role claims.
CREATE TABLE organization (
    id uuid PRIMARY KEY,
    display_name text NOT NULL,
    suspended_at timestamptz,
    lock_marker boolean NOT NULL DEFAULT false CHECK (NOT lock_marker)
);

CREATE TABLE membership (
    id uuid PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    organization_id uuid REFERENCES organization(id), -- NULL means a direct invitation
    display_name text NOT NULL,
    root_pin text NOT NULL UNIQUE CHECK (length(root_pin) = 44),
    suspended_at timestamptz,
    expires_at timestamptz NOT NULL,
    lock_marker boolean NOT NULL DEFAULT false CHECK (NOT lock_marker)
);
CREATE INDEX membership_login ON membership (issuer, subject);

-- Each login has at most one pending challenge and one selected relationship.
CREATE TABLE selection_challenge (
    login_id text PRIMARY KEY,
    membership_id uuid NOT NULL REFERENCES membership(id),
    nonce text NOT NULL UNIQUE,
    purpose text NOT NULL CHECK (purpose IN ('enroll','activate')),
    expires_at timestamptz NOT NULL
);

CREATE TABLE member_device (
    id uuid PRIMARY KEY,
    membership_id uuid NOT NULL REFERENCES membership(id),
    fingerprint text NOT NULL UNIQUE,
    classical_pin text NOT NULL UNIQUE,
    pq_pin text NOT NULL UNIQUE,
    encryption_pin text NOT NULL UNIQUE,
    evidence jsonb NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    UNIQUE (membership_id, id)
);

CREATE TABLE selected_identity (
    login_id text PRIMARY KEY,
    membership_id uuid NOT NULL,
    device_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    FOREIGN KEY (membership_id, device_id) REFERENCES member_device(membership_id, id)
);
