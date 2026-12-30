-- The deadline used by all existing authorization queries changes once, on acceptance.
-- Existing and legacy invitations keep their original effective deadline.
ALTER TABLE project_invite ADD COLUMN accept_until timestamptz;
ALTER TABLE project_invite ADD COLUMN access_days integer CHECK (access_days BETWEEN 1 AND 3650);
ALTER TABLE project_invite ADD CONSTRAINT project_invite_terms
    CHECK ((accept_until IS NULL) = (access_days IS NULL));

CREATE FUNCTION start_invitation_access() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog,public,pg_temp AS $$
DECLARE accepted timestamptz := clock_timestamp();
BEGIN
    IF OLD.state='invited' AND NEW.state='accepted' AND OLD.access_days IS NOT NULL THEN
        IF OLD.accept_until<=accepted OR OLD.expires_at<=accepted THEN
            RAISE EXCEPTION 'Acceptance window closed';
        END IF;
        NEW.expires_at := accepted + OLD.access_days * interval '24 hours';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER project_invite_lifetime BEFORE UPDATE OF state ON project_invite
    FOR EACH ROW EXECUTE FUNCTION start_invitation_access();
