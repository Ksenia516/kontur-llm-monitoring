BEGIN;
CREATE VIEW llm.daily_report WITH (security_barrier=true) AS
 SELECT m.service_code,(a.occurred_at AT TIME ZONE 'UTC')::date AS day,
 count(f.response_code) AS finished,count(*) FILTER(WHERE f.response_code>=500) AS errors,
 count(*) FILTER(WHERE a.decision='deny') AS rejected,
 round(100.0 * count(*) FILTER(WHERE f.response_code>=500) / NULLIF(count(f.response_code),0),2) AS error_pct,
 round(avg(CASE WHEN t.first_at >= t.received_at THEN 1000*extract(epoch FROM t.first_at-t.received_at) END),3) AS avg_ttft
 FROM llm.my_services m JOIN llm.access_event a USING(service_code)
 LEFT JOIN llm.request_stage f ON f.request_code=a.request_code AND f.stage='finished'
 LEFT JOIN LATERAL (SELECT min(occurred_at) FILTER(WHERE stage='received') received_at, min(occurred_at) FILTER(WHERE stage='first_token') first_at FROM llm.request_stage WHERE request_code=a.request_code) t ON true
 GROUP BY 1,2;
GRANT SELECT ON llm.daily_report TO pr9_engineer,pr9_analyst;


-- Пересчёт показателя версии правила на момент p_at и обновление оповещения (FR-08, B07)
CREATE FUNCTION llm.refresh_signal(p_version bigint, p_at timestamptz) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    r     llm.rule_version%ROWTYPE;
    val   numeric;
    live  bigint;
BEGIN
    SELECT * INTO r FROM llm.rule_version WHERE version_id = p_version;
    IF r.metric = 'denials' THEN
        SELECT count(*) INTO val FROM llm.access_event
        WHERE service_code = r.service_code AND decision = 'deny'
          AND occurred_at >  p_at - make_interval(secs => r.window_sec)
          AND occurred_at <= p_at;
    ELSIF r.metric = 'gpu_pct' THEN
        SELECT coalesce(max(m.gpu_pct), 0) INTO val
        FROM llm.measurement m
        JOIN llm.deployment d ON d.node_code = m.node_code
                             AND d.service_code = r.service_code
                             AND d.ended_at IS NULL
        WHERE m.measured_at >  p_at - make_interval(secs => r.window_sec)
          AND m.measured_at <= p_at;
    ELSE
        RETURN;
    END IF;

    SELECT alert_id INTO live FROM llm.alert
    WHERE version_id = p_version AND cleared_at IS NULL
    FOR UPDATE;

    IF val >= r.threshold THEN                 -- порог срабатывает при равенстве
        IF live IS NULL THEN
            INSERT INTO llm.alert (version_id, opened_at, metric_value)
            VALUES (p_version, p_at, val)
            RETURNING alert_id INTO live;
        ELSE
            UPDATE llm.alert SET metric_value = val WHERE alert_id = live;
        END IF;
        IF r.metric = 'denials' THEN           -- основания сигнала: отказы окна
            INSERT INTO llm.alert_evidence (alert_id, request_code)
            SELECT live, a.request_code FROM llm.access_event a
            WHERE a.service_code = r.service_code AND a.decision = 'deny'
              AND a.occurred_at >  p_at - make_interval(secs => r.window_sec)
              AND a.occurred_at <= p_at
            ON CONFLICT DO NOTHING;
        END IF;
    ELSIF live IS NOT NULL THEN                -- показатель ниже порога: сигнал снят
        UPDATE llm.alert SET cleared_at = greatest(p_at, opened_at) WHERE alert_id = live;
    END IF;
END $$;

-- действующие версии правил сервиса для показателя
CREATE FUNCTION llm.current_versions(p_service text, p_metric text) RETURNS SETOF bigint
LANGUAGE sql STABLE AS $$
    SELECT v.version_id FROM llm.rule_version v
    WHERE v.service_code = p_service AND v.metric = p_metric
      AND v.version_no = (SELECT max(x.version_no) FROM llm.rule_version x
                          WHERE x.service_code = v.service_code AND x.rule_code = v.rule_code);
$$;

CREATE FUNCTION llm.on_access_event() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE v bigint;
BEGIN
    IF NEW.decision = 'deny' THEN
        FOR v IN SELECT llm.current_versions(NEW.service_code, 'denials') LOOP
            PERFORM llm.refresh_signal(v, NEW.occurred_at);
        END LOOP;
    END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION llm.on_measurement() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE v bigint;
BEGIN
    FOR v IN
        SELECT llm.current_versions(d.service_code, 'gpu_pct')
        FROM llm.deployment d
        WHERE d.node_code = NEW.node_code AND d.ended_at IS NULL
    LOOP
        PERFORM llm.refresh_signal(v, NEW.measured_at);
    END LOOP;
    RETURN NULL;
END $$;

CREATE TRIGGER tr_access_signal AFTER INSERT ON llm.access_event
    FOR EACH ROW EXECUTE FUNCTION llm.on_access_event();
CREATE TRIGGER tr_measure_signal AFTER INSERT ON llm.measurement
    FOR EACH ROW EXECUTE FUNCTION llm.on_measurement();

REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA llm FROM PUBLIC;
COMMIT;
