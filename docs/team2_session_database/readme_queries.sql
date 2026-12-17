\echo -- T1: first five threats of UC-01
SELECT t->>'id' AS threat, t->'asset_ids' AS assets, t->>'stride' AS stride, t->>'kb_reference' AS pattern, t->>'item_status' AS item_status
FROM threat_artefacts a, jsonb_array_elements(a.content_json->'threats') t
WHERE a.usecase_id = 'UC-01' ORDER BY (substr(t->>'id', 2))::int LIMIT 5;
\echo -- T2: threats per STRIDE class, all use cases
SELECT t->>'stride' AS stride, count(*) FROM threat_artefacts a, jsonb_array_elements(a.content_json->'threats') t GROUP BY 1 ORDER BY 2 DESC;
\echo -- T3: coverage gaps per use case
SELECT usecase_id, jsonb_array_length(content_json->'coverage_gaps') AS gaps FROM threat_artefacts ORDER BY 1;
\echo -- R1: risk of the first threats of UC-01
SELECT r->>'threat_id' AS threat, r->>'overall_impact' AS impact, r->>'attack_feasibility' AS feasibility, r->>'risk' AS risk, r->>'suggested_treatment_rule' AS rule
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r
WHERE a.usecase_id = 'UC-01' ORDER BY (substr(r->>'threat_id', 2))::int LIMIT 5;
\echo -- R2: the model changes that were applied, with the quoted words
SELECT r->>'threat_id' AS threat, adj->>'item' AS item, adj->>'from_value' AS from_value, adj->>'to_value' AS to_value, adj->>'span' AS quoted_words, adj->>'span_field' AS from_field
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r, jsonb_array_elements(r->'rating_adjustments') adj
WHERE adj->>'accepted' = 'true' ORDER BY 1;
\echo -- R3: residual risk and the assumption behind it
SELECT r->>'risk' AS risk, r->>'residual_risk' AS residual, r->'residual_detail'->>'assumption_id' AS assumption, r->'residual_detail'->>'scripted' AS scripted, count(*)
FROM risk_artefacts a, jsonb_array_elements(a.content_json->'risks') r GROUP BY 1,2,3,4 ORDER BY 5 DESC;
\echo -- C1: attacker class and required level per threat of UC-02 (latest approved version)
SELECT m->>'threat_id' AS threat, m->>'attacker_class' AS class, m->>'rule_id' AS rule, m->>'assurance_component' AS component, m->>'sesip_level' AS sesip, m->>'cc_eal' AS eal
FROM (SELECT DISTINCT ON (usecase_id) * FROM compliance_artefacts WHERE approval_status = 'approved' ORDER BY usecase_id, version DESC) a, jsonb_array_elements(a.content_json->'mappings') m
WHERE a.usecase_id = 'UC-02' ORDER BY (substr(m->>'threat_id', 2))::int LIMIT 5;
\echo -- C2: the passage of the standard that each record quotes (latest approved version)
SELECT m->'standards_quote'->>'doc' AS doc, m->'standards_quote'->>'locator' AS locator, count(*)
FROM (SELECT DISTINCT ON (usecase_id) * FROM compliance_artefacts WHERE approval_status = 'approved' ORDER BY usecase_id, version DESC) a, jsonb_array_elements(a.content_json->'mappings') m GROUP BY 1,2;
\echo -- C3: the versions of the compliance rows (UC-01 and UC-02 have versions 1 and 2; take the latest approved one)
SELECT usecase_id, version, approval_status, approved_by, parent_version_id IS NOT NULL AS has_parent FROM compliance_artefacts ORDER BY usecase_id, version;
\echo -- C4: the 12 items that version 2 corrected (version 1 had a wrong asset criticality or authenticity flag)
SELECT v1.usecase_id, m1->>'threat_id' AS threat, m1->>'asset_id' AS asset, m1->>'asset_criticality' AS criticality_v1, m2->>'asset_criticality' AS criticality_v2, m1->>'authenticity_required' AS authenticity_v1, m2->>'authenticity_required' AS authenticity_v2
FROM compliance_artefacts v1 JOIN compliance_artefacts v2 ON v2.usecase_id = v1.usecase_id AND v1.version = 1 AND v2.version = 2, jsonb_array_elements(v1.content_json->'mappings') m1, jsonb_array_elements(v2.content_json->'mappings') m2
WHERE m1->>'threat_id' = m2->>'threat_id' AND (m1->>'asset_criticality', m1->>'authenticity_required') IS DISTINCT FROM (m2->>'asset_criticality', m2->>'authenticity_required')
ORDER BY 1, (substr(m1->>'threat_id', 2))::int;
\echo -- A1: the audit log of Team 2 (after Team 1's first 100 entries), by event
SELECT event_type, artefact_type, count(*) FROM audit_log WHERE seq > 100 GROUP BY 1,2 ORDER BY 1,2;
\echo -- A2: every approval is scripted
SELECT detail_json->>'level' AS level, detail_json->>'scripted' AS scripted, count(*) FROM audit_log WHERE event_type = 'human_approval' AND seq > 100 GROUP BY 1,2 ORDER BY 1;
\echo -- A3: the sign-off of each row
SELECT seq, artefact_type, detail_json->>'usecase_id' AS usecase, detail_json->>'items' AS items, detail_json->>'identity_checked' AS identity_checked, actor
FROM audit_log WHERE detail_json->>'level' = 'artefact' ORDER BY seq;
\echo -- S1: how Team 2 rows point to Team 1 rows
SELECT t.usecase_id, t.session_id = s.id AS same_session, (SELECT count(*) FROM jsonb_array_elements(a.content_json->'assets') x) AS team1_assets, t.total_threats
FROM threat_artefacts t JOIN tara_sessions s ON s.id = t.session_id JOIN asset_artefacts a ON a.session_id = t.session_id AND a.usecase_id = t.usecase_id ORDER BY 1;
\echo -- S2: threats whose asset id exists in Team 1's asset list
SELECT t.usecase_id, count(*) AS threats, count(*) FILTER (WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(a.content_json->'assets') x WHERE x->>'id' = th->'asset_ids'->>0)) AS asset_found
FROM threat_artefacts t JOIN asset_artefacts a ON a.session_id = t.session_id AND a.usecase_id = t.usecase_id, jsonb_array_elements(t.content_json->'threats') th GROUP BY 1 ORDER BY 1;
