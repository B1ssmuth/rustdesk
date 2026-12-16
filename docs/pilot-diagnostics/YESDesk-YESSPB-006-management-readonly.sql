\set ON_ERROR_STOP on
\pset pager off
\pset null '[SQL NULL]'
\if :{?device_id}
\else
  \echo 'Specify -v device_id=<registered-device-UUID>'
  \quit
\endif

BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';

SELECT d.id, d.hostname, d.last_heartbeat, d.metadata->>'agent_version' AS agent_version,
       a.protocol AS native_protocol, a.seen_at AS native_seen_at,
       m.received_at AS monitoring_received_at, m.metrics->>'software_received_at' AS software_received_at,
       m.metrics ? 'programs' AS machine_key_exists,
       jsonb_typeof(m.metrics->'programs') AS machine_json_type,
       CASE WHEN jsonb_typeof(m.metrics->'programs')='array'
            THEN jsonb_array_length(m.metrics->'programs') END AS machine_count,
       m.metrics->>'programs_truncated' AS machine_truncated,
       m.metrics ? 'additional_programs' AS additional_key_exists,
       jsonb_typeof(m.metrics->'additional_programs') AS additional_json_type,
       CASE WHEN jsonb_typeof(m.metrics->'additional_programs')='array'
            THEN jsonb_array_length(m.metrics->'additional_programs') END AS additional_count,
       m.metrics->>'additional_programs_truncated' AS additional_truncated,
       r.requested_at AS refresh_requested_at
FROM devices d
LEFT JOIN native_windows_agents a ON a.device_id=d.id AND a.agent_hash=d.agent_hash
LEFT JOIN windows_monitoring m ON m.device_id=d.id
LEFT JOIN software_inventory_refresh r ON r.device_id=d.id
WHERE d.id=:'device_id'::uuid;

WITH inventory AS (
    SELECT source.key AS source, entry.item
    FROM windows_monitoring m
    CROSS JOIN (VALUES ('programs'), ('additional_programs')) AS source(key)
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(m.metrics->source.key)='array'
             THEN m.metrics->source.key ELSE '[]'::jsonb END
    ) AS entry(item)
    WHERE m.device_id=:'device_id'::uuid
)
SELECT source, coalesce(item->>'installer_type','unknown') AS installer_type,
       item->>'user_sid' AS owner_sid, count(*) AS entries
FROM inventory
GROUP BY 1,2,3
ORDER BY 1,2,3;

SELECT source.key AS source, e.item->>'name' AS name, e.item->>'version' AS version,
       e.item->>'publisher' AS publisher, e.item->>'installer_type' AS installer_type,
       e.item->>'registry_view' AS registry_view, e.item->>'user_sid' AS owner_sid,
       e.item->>'product_code' AS product_code, e.item->>'package_name' AS package_name
FROM windows_monitoring m
CROSS JOIN (VALUES ('programs'), ('additional_programs')) AS source(key)
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(m.metrics->source.key)='array'
         THEN m.metrics->source.key ELSE '[]'::jsonb END
) AS e(item)
WHERE m.device_id=:'device_id'::uuid
ORDER BY 1,2,7,9;

\if :{?candidate_job}
WITH candidate AS (
    SELECT j.id,j.username,j.operator_sid,j.created_at,j.state,j.result
    FROM native_windows_jobs j
    WHERE j.device_id=:'device_id'::uuid AND j.id=:'candidate_job'::uuid
      AND j.operation='software_candidates'
)
SELECT id,username,operator_sid,created_at,state,result->>'code' AS job_error,
       CASE WHEN jsonb_typeof(result->'rows')='array' THEN jsonb_array_length(result->'rows') END AS allowed_count,
       CASE WHEN jsonb_typeof(result->'blocked')='array' THEN jsonb_array_length(result->'blocked') END AS blocked_count
FROM candidate;

WITH candidate AS (
    SELECT j.id,j.result
    FROM native_windows_jobs j
    WHERE j.device_id=:'device_id'::uuid AND j.id=:'candidate_job'::uuid
      AND j.operation='software_candidates'
)
SELECT c.id, source.key AS source, e.item->>'name' AS name, e.item->>'version' AS version,
       e.item->>'publisher' AS publisher,e.item->>'scope' AS scope,e.item->>'kind' AS kind,
       e.item->>'user_sid' AS owner_sid,e.item->>'product_code' AS product_code,e.item->>'reason' AS reason
FROM candidate c
CROSS JOIN (VALUES ('rows'), ('blocked')) AS source(key)
CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(c.result->source.key)='array'
         THEN c.result->source.key ELSE '[]'::jsonb END
) AS e(item)
WHERE e.item->>'name' ~* 'cpu[ -]*z|crystaldiskinfo|lightshot|google[ ]+chrome'
ORDER BY 3,2;
\else
SELECT id,username,created_at,state,result->>'code' AS job_error
FROM native_windows_jobs
WHERE device_id=:'device_id'::uuid AND operation='software_candidates'
ORDER BY created_at DESC LIMIT 10;
\endif
ROLLBACK;
