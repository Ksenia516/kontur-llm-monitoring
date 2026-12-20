BEGIN;
CREATE INDEX ix_denials_service_time ON llm.access_event(service_code, occurred_at) WHERE decision='deny';
CREATE INDEX ix_stage_request ON llm.request_stage(request_code);
CREATE INDEX ix_measure_node_time ON llm.measurement(node_code, measured_at);
CREATE INDEX ix_evidence_request ON llm.alert_evidence(request_code);
CREATE INDEX ix_audit_incident ON llm.audit_entry(incident_id);

-- 1. Повтор пары «источник, код события» в любом из трёх потоков (B01, FR-01)
CREATE FUNCTION llm.reject_duplicate_event() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm.access_event  WHERE source_code = NEW.source_code AND event_code = NEW.event_code)
    OR EXISTS (SELECT 1 FROM llm.request_stage WHERE source_code = NEW.source_code AND event_code = NEW.event_code)
    OR EXISTS (SELECT 1 FROM llm.measurement   WHERE source_code = NEW.source_code AND event_code = NEW.event_code) THEN
        RAISE EXCEPTION 'Событие %/% уже учтено', NEW.source_code, NEW.event_code
            USING ERRCODE = '23505';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_dup_access  BEFORE INSERT ON llm.access_event  FOR EACH ROW EXECUTE FUNCTION llm.reject_duplicate_event();
CREATE TRIGGER tr_dup_stage   BEFORE INSERT ON llm.request_stage FOR EACH ROW EXECUTE FUNCTION llm.reject_duplicate_event();
CREATE TRIGGER tr_dup_measure BEFORE INSERT ON llm.measurement   FOR EACH ROW EXECUTE FUNCTION llm.reject_duplicate_event();

-- 2. Решение шлюза согласовано с размещением запроса (DR-02, DR-04)
CREATE FUNCTION llm.check_decision_deployment() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE dep llm.deployment%ROWTYPE;
BEGIN
    SELECT d.* INTO dep FROM llm.request r JOIN llm.deployment d USING (deployment_id)
    WHERE r.request_code = NEW.request_code;
    IF NEW.decision = 'deny' AND FOUND THEN
        RAISE EXCEPTION 'Отклонённый запрос % не может иметь размещения', NEW.request_code
            USING ERRCODE = 'P8006';
    END IF;
    IF NEW.decision = 'allow' AND FOUND AND dep.service_code <> NEW.service_code THEN
        RAISE EXCEPTION 'Сервис решения % не совпадает с сервисом размещения %',
            NEW.service_code, dep.service_code USING ERRCODE = 'P8006';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_decision_deployment BEFORE INSERT OR UPDATE OF decision, service_code ON llm.access_event
    FOR EACH ROW EXECUTE FUNCTION llm.check_decision_deployment();

-- 3. Этап обработки возможен только для разрешённого и размещённого запроса
CREATE FUNCTION llm.check_stage_allowed() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM llm.access_event a JOIN llm.request r USING (request_code)
                   WHERE a.request_code = NEW.request_code AND a.decision = 'allow'
                     AND r.deployment_id IS NOT NULL) THEN
        RAISE EXCEPTION 'Запрос % не был допущен шлюзом к модели', NEW.request_code
            USING ERRCODE = 'P8005';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_stage_allowed BEFORE INSERT OR UPDATE OF request_code ON llm.request_stage
    FOR EACH ROW EXECUTE FUNCTION llm.check_stage_allowed();

-- 4. Журнал аудита неизменяем (NFR-05)
CREATE FUNCTION llm.forbid_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Записи таблицы % нельзя изменять или удалять', TG_TABLE_NAME
        USING ERRCODE = 'P8003';
END $$;
CREATE TRIGGER tr_audit_immutable BEFORE UPDATE OR DELETE ON llm.audit_entry
    FOR EACH ROW EXECUTE FUNCTION llm.forbid_change();
CREATE TRIGGER tr_audit_no_truncate BEFORE TRUNCATE ON llm.audit_entry
    FOR EACH STATEMENT EXECUTE FUNCTION llm.forbid_change();

-- 5. Версии правил: только добавление, номера подряд (FR-07)
CREATE FUNCTION llm.check_rule_version() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE last integer;
BEGIN
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'Версию правила нельзя изменить или удалить, создайте новую'
            USING ERRCODE = 'P8004';
    END IF;
    SELECT max(version_no) INTO last FROM llm.rule_version
    WHERE service_code = NEW.service_code AND rule_code = NEW.rule_code;
    IF NEW.version_no <> coalesce(last, 0) + 1 THEN
        RAISE EXCEPTION 'Ожидалась версия % правила %', coalesce(last, 0) + 1, NEW.rule_code
            USING ERRCODE = 'P8004';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_rule_version BEFORE INSERT OR UPDATE OR DELETE ON llm.rule_version
    FOR EACH ROW EXECUTE FUNCTION llm.check_rule_version();

-- 6. Оповещение: закрытый сигнал не переоткрывается, исходные поля не меняются (B07)
CREATE FUNCTION llm.check_alert_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.version_id <> OLD.version_id OR NEW.opened_at <> OLD.opened_at
       OR (OLD.cleared_at IS NOT NULL AND NEW.cleared_at IS DISTINCT FROM OLD.cleared_at)
       OR (OLD.cleared_at IS NOT NULL AND NEW.metric_value <> OLD.metric_value) THEN
        RAISE EXCEPTION 'Снятое оповещение % изменять нельзя', OLD.alert_id
            USING ERRCODE = 'P8011';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_alert_update BEFORE UPDATE ON llm.alert
    FOR EACH ROW EXECUTE FUNCTION llm.check_alert_update();

-- 7. Основание сигнала — отказ того же сервиса, что и правило (DR-06)
CREATE FUNCTION llm.check_evidence() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM llm.alert al
                   JOIN llm.rule_version v USING (version_id)
                   JOIN llm.access_event a ON a.request_code = NEW.request_code
                   WHERE al.alert_id = NEW.alert_id AND v.metric = 'denials'
                     AND a.decision = 'deny' AND a.service_code = v.service_code) THEN
        RAISE EXCEPTION 'Событие % не может быть основанием сигнала %', NEW.request_code, NEW.alert_id
            USING ERRCODE = 'P8009';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_evidence BEFORE INSERT ON llm.alert_evidence
    FOR EACH ROW EXECUTE FUNCTION llm.check_evidence();

-- 8. На узле одновременно работает не более одного размещения (DR-01)
CREATE FUNCTION llm.check_deployment_overlap() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm.deployment d
               WHERE d.node_code = NEW.node_code AND d.deployment_id <> NEW.deployment_id
                 AND tstzrange(d.started_at, d.ended_at) && tstzrange(NEW.started_at, NEW.ended_at)) THEN
        RAISE EXCEPTION 'Узел % уже занят в этот период', NEW.node_code USING ERRCODE = 'P8010';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_deployment_overlap BEFORE INSERT OR UPDATE ON llm.deployment
    FOR EACH ROW EXECUTE FUNCTION llm.check_deployment_overlap();

-- 9. Нельзя отозвать допуск или сменить роль у исполнителя незакрытых карточек (B06)
CREATE FUNCTION llm.check_permission_revoke() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm.incident i
               JOIN llm.incident_alert ia USING (incident_id)
               JOIN llm.alert a USING (alert_id)
               JOIN llm.rule_version v USING (version_id)
               WHERE i.assignee_id = OLD.employee_id AND i.status = 'in_progress'
                 AND v.service_code = OLD.service_code) THEN
        RAISE EXCEPTION 'У сотрудника % есть карточки в работе по сервису %',
            OLD.employee_id, OLD.service_code USING ERRCODE = 'P8008';
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER tr_permission_revoke BEFORE DELETE ON llm.permission
    FOR EACH ROW EXECUTE FUNCTION llm.check_permission_revoke();

CREATE FUNCTION llm.check_role_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM llm.incident
               WHERE assignee_id = OLD.employee_id AND status = 'in_progress') THEN
        RAISE EXCEPTION 'У сотрудника % есть карточки в работе', OLD.employee_id
            USING ERRCODE = 'P8008';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER tr_employee_role BEFORE UPDATE OF role_code ON llm.employee
    FOR EACH ROW WHEN (OLD.role_code IS DISTINCT FROM NEW.role_code)
    EXECUTE FUNCTION llm.check_role_change();

REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA llm FROM PUBLIC;
COMMIT;
