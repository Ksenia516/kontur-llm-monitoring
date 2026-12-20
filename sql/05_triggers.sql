BEGIN;
-- BEFORE: допустимы только open -> in_progress и in_progress -> closed (О2)
CREATE FUNCTION llm.guard_transition() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT ((OLD.status = 'open'        AND NEW.status = 'in_progress')
         OR (OLD.status = 'in_progress' AND NEW.status = 'closed')) THEN
        RAISE EXCEPTION 'Запрещён переход % -> %', OLD.status, NEW.status
            USING ERRCODE = 'P8001';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER tr_guard_transition
    BEFORE UPDATE OF status ON llm.incident
    FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status)
    EXECUTE FUNCTION llm.guard_transition();

-- AFTER: по одной записи аудита на каждое изменённое поле (B08, NFR-05)
CREATE FUNCTION llm.log_incident() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    actor bigint := nullif(current_setting('llm.actor_id', true), '')::bigint;
BEGIN
    IF actor IS NULL THEN
        RAISE EXCEPTION 'Не указан автор изменения инцидента %', NEW.incident_id
            USING ERRCODE = 'P8002';
    END IF;
    IF NEW.assignee_id IS DISTINCT FROM OLD.assignee_id THEN
        INSERT INTO llm.audit_entry
            (employee_id, incident_id, changed_at, action, old_value, new_value)
        VALUES (actor, NEW.incident_id, clock_timestamp(),
                'assign', OLD.assignee_id::text, NEW.assignee_id::text);
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        INSERT INTO llm.audit_entry
            (employee_id, incident_id, changed_at, action, old_value, new_value)
        VALUES (actor, NEW.incident_id, clock_timestamp(),
                'status', OLD.status, NEW.status);
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER tr_log_incident
    AFTER UPDATE OF status, assignee_id ON llm.incident
    FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.assignee_id IS DISTINCT FROM NEW.assignee_id)
    EXECUTE FUNCTION llm.log_incident();
COMMIT;
