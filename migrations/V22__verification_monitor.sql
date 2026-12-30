-- Bounded, transient telemetry. No quotes, challenges, bearer credentials or raw certificates.
-- This table is never consulted for an authorization decision.
CREATE TABLE trust_monitor (
    policy uuid PRIMARY KEY REFERENCES workload_trust(id),
    events jsonb NOT NULL CHECK (jsonb_array_length(events) BETWEEN 1 AND 24),
    health jsonb
);
