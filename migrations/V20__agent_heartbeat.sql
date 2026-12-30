-- Operational only. Never restore a live signal from backup.
CREATE TABLE agent_heartbeat (
    set_id uuid NOT NULL,
    binding uuid NOT NULL,
    revision integer NOT NULL,
    issued bigint NOT NULL,
    packet jsonb NOT NULL,
    PRIMARY KEY (set_id,binding),
    FOREIGN KEY (binding,set_id,revision) REFERENCES agent_job(id,set_id,revision)
);
