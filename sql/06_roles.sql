-- ПР №9. PostgreSQL 16. После 01–05, один раз на отдельном учебном стенде.
-- Роли общие для кластера. При совпадении имён транзакция остановится.
-- Учебные логины без паролей. Не назначать им членство в других группах.
BEGIN;
CREATE ROLE pr9_engineer NOLOGIN;
CREATE ROLE pr9_analyst NOLOGIN;
CREATE ROLE pr9_executor NOLOGIN;
CREATE ROLE pr9_anna LOGIN INHERIT;
CREATE ROLE pr9_vera LOGIN INHERIT;
CREATE ROLE pr9_ivan LOGIN INHERIT;
CREATE ROLE pr9_oleg LOGIN INHERIT;
GRANT pr9_engineer TO pr9_ivan, pr9_oleg;
GRANT pr9_analyst TO pr9_anna, pr9_vera;

-- Закрыть прямой доступ и стандартное право PUBLIC на вызов подпрограмм.
REVOKE ALL ON SCHEMA llm FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA llm FROM PUBLIC, pr9_engineer, pr9_analyst;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA llm FROM PUBLIC, pr9_engineer, pr9_analyst;
REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA llm FROM PUBLIC, pr9_engineer, pr9_analyst;
GRANT USAGE ON SCHEMA llm TO pr9_engineer, pr9_analyst, pr9_executor;

-- B06: личность определяется исходным логином PostgreSQL, а не параметром GUI.
CREATE VIEW llm.my_services WITH (security_barrier=true) AS
 SELECT e.employee_id, e.role_code, s.service_code, s.name
 FROM llm.employee e JOIN llm.permission p USING(employee_id)
 JOIN llm.service s USING(service_code)
 WHERE 'pr9_'||e.login=session_user::text
 AND pg_has_role(session_user,('pr9_'||e.role_code)::name,'member');

-- FR-06: только аналитику, без текстов обращений.
CREATE VIEW llm.denials WITH (security_barrier=true) AS
 SELECT a.service_code,a.occurred_at,a.request_code,a.client_code,a.reason
 FROM llm.access_event a JOIN llm.my_services m USING(service_code)
 WHERE a.decision='deny' AND m.role_code='analyst';

-- FR-04, FR-05: технические сведения без кода клиента.
CREATE VIEW llm.node_load WITH (security_barrier=true) AS
 SELECT d.service_code,d.model_version,d.node_code,x.measured_at,
        x.gpu_pct,x.memory_mb,x.queue_size
 FROM llm.measurement x JOIN llm.deployment d USING(node_code)
 JOIN llm.my_services m USING(service_code)
 WHERE m.role_code='engineer' AND x.measured_at>=d.started_at
 AND (d.ended_at IS NULL OR x.measured_at<d.ended_at);

-- FR-03, FR-10: обеим ролям только агрегаты своих сервисов.
CREATE VIEW llm.service_summary WITH (security_barrier=true) AS
 SELECT m.service_code,count(f.response_code) AS finished,
        count(*) FILTER(WHERE f.response_code>=500) AS errors
 FROM llm.my_services m LEFT JOIN llm.access_event a
 ON a.service_code=m.service_code AND a.decision='allow'
 LEFT JOIN llm.request_stage f ON f.request_code=a.request_code AND f.stage='finished'
 GROUP BY m.service_code;

-- FR-07/08: читать правила и сигналы разрешено в своей области.
CREATE VIEW llm.my_rules WITH (security_barrier=true) AS
 SELECT v.* FROM llm.rule_version v JOIN llm.my_services m USING(service_code)
 WHERE v.scope=CASE m.role_code WHEN 'engineer' THEN 'performance' ELSE 'security' END;
CREATE VIEW llm.my_alerts WITH (security_barrier=true) AS
 SELECT a.*,r.service_code,r.scope FROM llm.alert a JOIN llm.my_rules r USING(version_id);
-- FR-09: видим карточку только при доступе ко всем её сигналам.
CREATE VIEW llm.my_incidents WITH (security_barrier=true) AS
 SELECT i.* FROM llm.incident i
 WHERE EXISTS(SELECT FROM llm.incident_alert x WHERE x.incident_id=i.incident_id)
 AND NOT EXISTS (
   SELECT FROM llm.incident_alert x WHERE x.incident_id=i.incident_id
   AND NOT EXISTS(SELECT FROM llm.my_alerts a WHERE a.alert_id=x.alert_id));
CREATE VIEW llm.my_history WITH (security_barrier=true) AS
 SELECT h.* FROM llm.audit_entry h JOIN llm.my_incidents i USING(incident_id);
GRANT SELECT ON llm.my_services,llm.service_summary,llm.my_rules,
 llm.my_alerts,llm.my_incidents,llm.my_history TO pr9_analyst,pr9_engineer;
GRANT SELECT ON llm.denials TO pr9_analyst;
GRANT SELECT ON llm.node_load TO pr9_engineer;

-- Служебный владелец, недоступный для входа. Ограниченный набор зависимостей.
GRANT SELECT ON llm.my_services,llm.my_incidents,llm.access_event,llm.request_stage,
 llm.employee,llm.permission,llm.incident,llm.incident_alert,llm.alert,llm.rule_version
 TO pr9_executor;
GRANT UPDATE(assignee_id,status,conclusion) ON llm.incident TO pr9_executor;
GRANT INSERT ON llm.audit_entry TO pr9_executor;
GRANT EXECUTE ON FUNCTION llm.ttft_ms(text) TO pr9_executor;
GRANT EXECUTE ON PROCEDURE llm.take_incident(bigint,bigint) TO pr9_executor;
-- Не позволять временным объектам менять разрешение имён в коде ПР №8.
ALTER PROCEDURE llm.take_incident(bigint,bigint) SET search_path=pg_catalog,llm,pg_temp;
-- FR-03: для недоступного и несуществующего кода одинаковый NULL.
CREATE FUNCTION llm.my_ttft(p_code text) RETURNS numeric
LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,llm,pg_temp AS $$
 SELECT llm.ttft_ms(a.request_code) FROM llm.access_event a
 JOIN llm.my_services m USING(service_code)
 WHERE a.request_code=p_code AND m.role_code='engineer' AND a.decision='allow';
$$;
-- FR-09: идентификатор исполнителя нельзя передать извне.
CREATE PROCEDURE llm.take_mine(p_id bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,llm,pg_temp AS $$
DECLARE actor bigint;
BEGIN
 SELECT employee_id INTO actor FROM llm.my_services LIMIT 1;
 IF actor IS NULL OR NOT EXISTS(SELECT FROM llm.my_incidents WHERE incident_id=p_id)
 THEN RAISE EXCEPTION 'Нет доступа к карточке' USING ERRCODE='42501'; END IF;
 CALL llm.take_incident(p_id,actor);
 -- Проверка отложенной связи выполняется с правами служебной роли.
 SET CONSTRAINTS llm.incident_has_alert IMMEDIATE;
 SET CONSTRAINTS llm.incident_has_alert DEFERRED;
END $$;
-- B08: закрывать можно лишь свою карточку, автор аудита выводится из логина.
CREATE PROCEDURE llm.close_mine(p_id bigint,p_result text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,llm,pg_temp AS $$
DECLARE actor bigint;
BEGIN
 SELECT employee_id INTO actor FROM llm.my_services LIMIT 1;
 IF actor IS NULL OR NOT EXISTS(SELECT FROM llm.my_incidents WHERE incident_id=p_id)
 THEN RAISE EXCEPTION 'Нет доступа к карточке' USING ERRCODE='42501'; END IF;
 PERFORM set_config('llm.actor_id',actor::text,true);
 UPDATE llm.incident SET status='closed',conclusion=p_result
 WHERE incident_id=p_id AND assignee_id=actor AND status='in_progress';
 IF NOT FOUND THEN RAISE EXCEPTION 'Не назначена текущему сотруднику' USING ERRCODE='42501'; END IF;
 SET CONSTRAINTS llm.incident_has_alert IMMEDIATE;
 SET CONSTRAINTS llm.incident_has_alert DEFERRED;
END $$;
REVOKE EXECUTE ON ALL ROUTINES IN SCHEMA llm FROM PUBLIC;
GRANT CREATE ON SCHEMA llm TO pr9_executor;
-- FR-07: создание новой версии только своего правила, старую не меняем.
GRANT SELECT ON llm.my_rules,llm.my_alerts TO pr9_executor;
GRANT INSERT ON llm.rule_version,llm.incident,llm.incident_alert TO pr9_executor;
CREATE PROCEDURE llm.revise_rule(p_version bigint,p_threshold numeric,p_seconds integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,llm,pg_temp AS $$
DECLARE v llm.rule_version%ROWTYPE; actor bigint; new_id bigint;
BEGIN
 SELECT * INTO v FROM llm.my_rules WHERE version_id=p_version;
 IF NOT FOUND THEN RAISE EXCEPTION 'Нет доступа к правилу' USING ERRCODE='42501'; END IF;
 SELECT employee_id INTO actor FROM llm.my_services WHERE service_code=v.service_code;
 INSERT INTO llm.rule_version(service_code,rule_code,version_no,scope,metric,threshold,window_sec,activated_at)
 VALUES(v.service_code,v.rule_code,v.version_no+1,v.scope,v.metric,p_threshold,p_seconds,clock_timestamp())
 RETURNING version_id INTO new_id;
 INSERT INTO llm.audit_entry(employee_id,version_id,changed_at,action,old_value,new_value)
 VALUES(actor,new_id,clock_timestamp(),'activate',v.version_no::text,(v.version_no+1)::text);
END $$;
-- FR-09: создание карточки и первой связи с разрешённым сигналом.
CREATE PROCEDURE llm.open_mine(p_alert bigint, OUT p_incident bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,llm,pg_temp AS $$
DECLARE actor bigint; item bigint;
BEGIN
 SELECT m.employee_id INTO actor FROM llm.my_alerts a JOIN llm.my_services m USING(service_code)
 WHERE a.alert_id=p_alert;
 IF NOT FOUND THEN RAISE EXCEPTION 'Нет доступа к сигналу' USING ERRCODE='42501'; END IF;
 INSERT INTO llm.incident(opened_at) VALUES(clock_timestamp()) RETURNING incident_id INTO item;
 p_incident := item;
 INSERT INTO llm.incident_alert(incident_id,alert_id) VALUES(item,p_alert);
 INSERT INTO llm.audit_entry(employee_id,incident_id,changed_at,action,new_value)
 VALUES(actor,item,clock_timestamp(),'status','open');
 SET CONSTRAINTS llm.incident_has_alert IMMEDIATE;
 SET CONSTRAINTS llm.incident_has_alert DEFERRED;
END $$;
ALTER PROCEDURE llm.revise_rule(bigint,numeric,integer) OWNER TO pr9_executor;
ALTER PROCEDURE llm.open_mine(bigint) OWNER TO pr9_executor;
REVOKE EXECUTE ON PROCEDURE llm.revise_rule(bigint,numeric,integer),llm.open_mine(bigint) FROM PUBLIC;
GRANT EXECUTE ON PROCEDURE llm.revise_rule(bigint,numeric,integer),llm.open_mine(bigint)
 TO pr9_analyst,pr9_engineer;
ALTER FUNCTION llm.my_ttft(text) OWNER TO pr9_executor;
ALTER PROCEDURE llm.take_mine(bigint) OWNER TO pr9_executor;
ALTER PROCEDURE llm.close_mine(bigint,text) OWNER TO pr9_executor;
REVOKE CREATE ON SCHEMA llm FROM pr9_executor;
GRANT EXECUTE ON FUNCTION llm.my_ttft(text) TO pr9_engineer;
GRANT EXECUTE ON PROCEDURE llm.take_mine(bigint),llm.close_mine(bigint,text)
 TO pr9_analyst,pr9_engineer;
COMMIT;
