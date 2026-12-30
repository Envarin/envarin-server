-- Only the current encrypted observation and a short-lived request. Neither
-- belongs in backups. Accepted work lives in the Agent's signed journal.
CREATE TABLE rotation_exchange (
    set_id uuid NOT NULL,
    binding uuid NOT NULL,
    revision integer NOT NULL,
    issued bigint NOT NULL,
    report jsonb NOT NULL,
    request jsonb,
    PRIMARY KEY (set_id,binding),
    FOREIGN KEY (binding,set_id,revision) REFERENCES agent_job(id,set_id,revision)
);
