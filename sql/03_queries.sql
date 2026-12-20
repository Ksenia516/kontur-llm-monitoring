-- ПР № 7. Выполнить после 01_create_tables.sql и 02_insert_data.sql.
SET search_path = llm, pg_catalog;
SET TIME ZONE 'UTC';

-- Запрос 1. Найти инциденты, ожидающие назначения.
-- WHERE, ORDER BY. Ожидаются карточки 9 и 10 от старшей к новой.
SELECT incident_id, opened_at::time AS opened_utc
FROM incident
WHERE status = 'open' AND assignee_id IS NULL
ORDER BY opened_at, incident_id;

-- Запрос 2. Показать три максимума загрузки GPU за период наблюдения.
-- ORDER BY, LIMIT. Ожидаются 96, 95 и 94 % на N3.
SELECT node_code, measured_at::date AS day_utc, gpu_pct
FROM measurement
ORDER BY gpu_pct DESC, measured_at, event_code
LIMIT 3;

-- Запрос 3. Определить сервисы, доступные инженеру ivan.
-- JOIN трёх таблиц. Ожидаются сервисы A и B.
SELECT s.service_code, s.name
FROM employee e
JOIN permission p USING (employee_id)
JOIN service s USING (service_code)
WHERE e.login = 'ivan'
ORDER BY s.service_code;

-- Запрос 4. Восстановить хронологию успешного запроса Q107.
-- Фильтр и вычисление времени от начала оконной функцией. Три этапа.
SELECT stage, round(1000 * extract(epoch FROM
       occurred_at - min(occurred_at) OVER ())) AS elapsed_ms
FROM request_stage
WHERE request_code = 'Q107'
ORDER BY occurred_at, event_code;

-- Запрос 5. Выяснить причины отказов сервиса A за первые три дня.
-- Полуоткрытый период, GROUP BY. Ожидаются 9 и 6 отказов.
SELECT reason, count(*) AS denials
FROM access_event
WHERE service_code = 'A' AND decision = 'deny'
  AND occurred_at >= '2026-12-01 00:00+00'
  AND occurred_at <  '2026-12-04 00:00+00'
GROUP BY reason
ORDER BY denials DESC, reason;

-- Запрос 6. Найти дни с двумя и более ошибками сервиса.
-- WHERE до группировки, HAVING после. Ожидается 5 декабря, B.
SELECT a.service_code, s.occurred_at::date AS day_utc,
       count(*) AS errors
FROM request_stage s JOIN access_event a USING (request_code)
WHERE s.stage = 'finished' AND s.response_code BETWEEN 500 AND 599
GROUP BY a.service_code, s.occurred_at::date
HAVING count(*) >= 2
ORDER BY day_utc, a.service_code;

-- Запрос 7. Рассчитать долю 5xx без отказов шлюза.
-- LEFT JOIN и FILTER. A: 2 из 24, B: 3 из 24.
SELECT d.service_code, count(f.response_code) AS total,
       count(*) FILTER (WHERE f.response_code >= 500) AS errors,
       round(100.0 * count(*) FILTER (WHERE f.response_code >= 500)
             / nullif(count(f.response_code), 0), 2) AS pct
FROM service d
LEFT JOIN access_event a ON a.service_code=d.service_code
                         AND a.decision='allow'
LEFT JOIN request_stage f ON f.request_code=a.request_code
                          AND f.stage='finished'
GROUP BY d.service_code ORDER BY d.service_code;

-- Запрос 8. Сравнить время до первого токена версий A при очереди 1–3.
-- CTE, LATERAL, AVG. Ожидаются 10 пар v1 и 12 пар v2.
WITH times AS (
  SELECT request_code,
    min(occurred_at) FILTER (WHERE stage='received') AS t0,
    min(occurred_at) FILTER (WHERE stage='first_token') AS t1
  FROM request_stage GROUP BY request_code
)
SELECT d.model_version, count(*) AS samples,
       round(avg(1000 * extract(epoch FROM t.t1-t.t0)), 2) AS avg_ms
FROM times t JOIN request r USING (request_code)
JOIN deployment d USING (deployment_id)
JOIN LATERAL (
  SELECT queue_size FROM measurement m
  WHERE m.node_code=d.node_code AND m.measured_at <= t.t0
  ORDER BY measured_at DESC, source_code, event_code LIMIT 1
) last_sample ON true
WHERE d.service_code='A' AND t.t1 >= t.t0
  AND last_sample.queue_size BETWEEN 1 AND 3
GROUP BY d.model_version ORDER BY d.model_version;

-- Запрос 9. Выявить активные сигналы без карточки инцидента.
-- NOT EXISTS. Ожидаются сигналы 11 и 12.
SELECT a.alert_id, v.service_code, v.metric, a.metric_value
FROM alert a JOIN rule_version v USING (version_id)
WHERE a.cleared_at IS NULL AND NOT EXISTS (
  SELECT 1 FROM incident_alert i WHERE i.alert_id=a.alert_id
)
ORDER BY a.alert_id;

-- Запрос 10. Установить, какие клиенты вызвали сигнал 1.
-- JOIN и GROUP BY. Ожидаются три клиента и пять отказов суммарно.
SELECT a.client_code, count(*) AS denials
FROM alert_evidence e JOIN access_event a USING (request_code)
WHERE e.alert_id=1 AND a.decision='deny'
GROUP BY a.client_code ORDER BY a.client_code;

-- Запрос 11. Оценить текущую нагрузку и число закрытий сотрудников.
-- LEFT JOIN и FILTER. Четыре сотрудника, всего 2 в работе и 6 закрыто.
SELECT e.login,
       count(*) FILTER (WHERE i.status='in_progress') AS active,
       count(*) FILTER (WHERE i.status='closed') AS closed
FROM employee e LEFT JOIN incident i ON i.assignee_id=e.employee_id
GROUP BY e.employee_id, e.login ORDER BY e.login;

-- Запрос 12. Определить среднее время закрытия по областям контроля.
-- CTE, DISTINCT, AVG. По 3 карточки, 179 с для performance и 164 с для security.
WITH cases AS (
  SELECT DISTINCT ia.incident_id, v.scope
  FROM incident_alert ia JOIN alert a USING (alert_id)
  JOIN rule_version v USING (version_id)
), ends AS (
  SELECT incident_id, max(changed_at) AS closed_at
  FROM audit_entry WHERE action='status' AND new_value='closed'
  GROUP BY incident_id
)
SELECT c.scope, count(*) AS cases_closed,
       round(avg(extract(epoch FROM e.closed_at-i.opened_at)),1) AS avg_sec
FROM cases c JOIN incident i USING (incident_id)
JOIN ends e USING (incident_id)
WHERE i.status='closed'
GROUP BY c.scope ORDER BY c.scope;
