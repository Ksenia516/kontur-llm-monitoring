BEGIN;
CREATE FUNCTION llm.ttft_ms(p_request text) RETURNS numeric
LANGUAGE sql STABLE STRICT AS $$
    WITH pair AS (
        SELECT min(occurred_at) FILTER (WHERE stage = 'received')    AS t0,
               min(occurred_at) FILTER (WHERE stage = 'first_token') AS t1
        FROM llm.request_stage
        WHERE request_code = p_request
    )
    SELECT CASE WHEN t1 >= t0
                THEN round(1000 * extract(epoch FROM t1 - t0), 3) END
    FROM pair;
$$;

-- Назначение сотрудника и перевод свободной карточки в работу одной операцией (FR-09, B06, О2)
CREATE PROCEDURE llm.take_incident(p_incident bigint, p_employee bigint)
LANGUAGE plpgsql AS $$
DECLARE
    item     llm.incident%ROWTYPE;
    worker   llm.employee%ROWTYPE;
    sig      record;
    prev     text;
    n_alerts integer := 0;
BEGIN
    SELECT * INTO item FROM llm.incident
    WHERE incident_id = p_incident
    FOR UPDATE;                        -- второй вызов ждёт завершения первого
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Инцидент % не найден', p_incident USING ERRCODE = 'P0002';
    END IF;
    IF item.status <> 'open' OR item.assignee_id IS NOT NULL THEN
        RAISE EXCEPTION 'Инцидент % уже принят в работу', p_incident USING ERRCODE = '55000';
    END IF;

    SELECT * INTO worker FROM llm.employee WHERE employee_id = p_employee;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Сотрудник % не найден', p_employee USING ERRCODE = 'P0002';
    END IF;

    -- каждый сигнал карточки: область правила соответствует роли, сервис — допуску
    FOR sig IN
        SELECT v.service_code, v.scope
        FROM llm.incident_alert ia
        JOIN llm.alert a        USING (alert_id)
        JOIN llm.rule_version v USING (version_id)
        WHERE ia.incident_id = p_incident
    LOOP
        n_alerts := n_alerts + 1;
        IF (sig.scope = 'security'    AND worker.role_code <> 'analyst')
        OR (sig.scope = 'performance' AND worker.role_code <> 'engineer')
        OR NOT EXISTS (SELECT 1 FROM llm.permission p
                       WHERE p.employee_id = p_employee
                         AND p.service_code = sig.service_code) THEN
            RAISE EXCEPTION 'Сотрудник % не может принять инцидент %', p_employee, p_incident
                USING ERRCODE = '42501';
        END IF;
    END LOOP;
    IF n_alerts = 0 THEN
        RAISE EXCEPTION 'У инцидента % нет оповещений', p_incident USING ERRCODE = '23514';
    END IF;

    -- автор изменения передаётся триггеру аудита через параметр транзакции
    prev := current_setting('llm.actor_id', true);
    PERFORM set_config('llm.actor_id', p_employee::text, true);
    UPDATE llm.incident
    SET assignee_id = p_employee, status = 'in_progress'
    WHERE incident_id = p_incident;
    PERFORM set_config('llm.actor_id', coalesce(prev, ''), true);
END $$;
COMMIT;
