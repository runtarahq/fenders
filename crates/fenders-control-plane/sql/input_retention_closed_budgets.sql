CREATE OR REPLACE VIEW execution_inputs_retirable AS
 SELECT id,
    updated
   FROM executions e
  WHERE ((NOT reserved) AND (inputs_retired_at IS NULL) AND (jsonb_typeof(spec) = 'object'::text) AND (spec ?| ARRAY['env'::text, 'endpoint_env'::text]) AND ((COALESCE((spec -> 'env'::text), '{}'::jsonb) <> '{}'::jsonb) OR (COALESCE((spec -> 'endpoint_env'::text), '{}'::jsonb) <> '{}'::jsonb)) AND (GREATEST(created, updated, finished_at) < (now() - '30 days'::interval)) AND (((state = 'stopped'::text) AND (node_id IS NULL)) OR ((state = ANY (ARRAY['exited'::text, 'failed'::text])) AND (finished_at IS NOT NULL) AND
        CASE
            WHEN ((observation ->> 'exit_code'::text) ~ '^[0-9]{1,3}$'::text) THEN ((((observation ->> 'exit_code'::text))::integer >= 0) AND (((observation ->> 'exit_code'::text))::integer <= 255))
            ELSE false
        END)) AND (NOT (EXISTS ( SELECT 1
           FROM (( SELECT e.id AS resource_id,
                    NULL::integer AS target_revision
                UNION ALL
                 SELECT e.deployment_id,
                    e.revision
                UNION ALL
                 SELECT r.id,
                    NULL::integer AS int4
                   FROM app_runs r
                  WHERE (r.execution_id = e.id)) refs
             JOIN operations o USING (resource_id))
          WHERE (((refs.target_revision IS NULL) OR (o.target_revision = refs.target_revision)) AND ((o.state = 'pending'::text) OR (GREATEST(o.created, o.updated) >= (now() - '30 days'::interval))))))) AND (NOT (EXISTS ( SELECT 1
           FROM (app_runs r
             LEFT JOIN app_run_dispatch d ON ((d.run_id = r.id)))
          WHERE ((r.execution_id = e.id) AND ((r.admission <> 'admitted'::text) OR (d.state = 'pending'::text) OR (GREATEST(r.created, r.admission_updated, d.created, d.updated, d.deadline) >= (now() - '30 days'::interval))))))) AND (NOT (EXISTS ( SELECT 1
           FROM execution_egress_budgets b
          WHERE ((b.execution_id = e.id) AND ((b.state NOT IN ('frozen'::text, 'closed'::text)) OR (b.held_bytes <> 0)))))));

CREATE OR REPLACE VIEW release_inputs_retirable AS
 SELECT id,
    unreferenced_since
   FROM app_releases l
  WHERE ((inputs_retired_at IS NULL) AND (unreferenced_since < (now() - '30 days'::interval)) AND (state = ANY (ARRAY['ready'::text, 'failed'::text])) AND (GREATEST(created, updated) < (now() - '30 days'::interval)) AND (jsonb_typeof(configuration) = 'object'::text) AND (jsonb_typeof(spec) = 'object'::text) AND ((COALESCE((configuration -> 'env'::text), '{}'::jsonb) <> '{}'::jsonb) OR (COALESCE((spec -> 'env'::text), '{}'::jsonb) <> '{}'::jsonb) OR (COALESCE((spec -> 'endpoint_env'::text), '{}'::jsonb) <> '{}'::jsonb)) AND (NOT (EXISTS ( SELECT 1
           FROM apps a
          WHERE ((l.id = a.active_release_id) OR (l.id = a.target_release_id))))) AND (NOT (EXISTS ( SELECT 1
           FROM operations o
          WHERE ((o.resource_id = l.id) AND ((o.state = 'pending'::text) OR (GREATEST(o.created, o.updated) >= (now() - '30 days'::interval))))))) AND (NOT (EXISTS ( SELECT 1
           FROM ingress_reservations i
          WHERE (i.release_id = l.id)))) AND (NOT (EXISTS ( SELECT 1
           FROM (app_runs r
             LEFT JOIN app_run_dispatch d ON ((d.run_id = r.id)))
          WHERE ((r.release_id = l.id) AND ((r.admission = 'pending'::text) OR (d.state = 'pending'::text) OR (GREATEST(r.created, r.admission_updated, d.created, d.updated, d.deadline) >= (now() - '30 days'::interval))))))) AND (NOT (EXISTS ( SELECT 1
           FROM (app_runs r
             JOIN operations o ON ((o.resource_id = r.id)))
          WHERE ((r.release_id = l.id) AND ((o.state = 'pending'::text) OR (GREATEST(o.created, o.updated) >= (now() - '30 days'::interval))))))) AND (NOT (EXISTS ( SELECT 1
           FROM (( SELECT r.execution_id
                   FROM app_runs r
                  WHERE ((r.release_id = l.id) AND (r.execution_id IS NOT NULL))
                UNION
                 SELECT h.execution_id
                   FROM app_http_attempts h
                  WHERE (h.release_id = l.id)) refs
             JOIN executions e ON ((e.id = refs.execution_id)))
          WHERE (e.reserved OR (GREATEST(e.created, e.updated, e.finished_at) >= (now() - '30 days'::interval)) OR (NOT (((e.state = 'stopped'::text) AND (e.node_id IS NULL)) OR ((e.state = ANY (ARRAY['exited'::text, 'failed'::text])) AND (e.finished_at IS NOT NULL) AND
                CASE
                    WHEN ((e.observation ->> 'exit_code'::text) ~ '^[0-9]{1,3}$'::text) THEN ((((e.observation ->> 'exit_code'::text))::integer >= 0) AND (((e.observation ->> 'exit_code'::text))::integer <= 255))
                    ELSE false
                END))) OR (EXISTS ( SELECT 1
                   FROM execution_egress_budgets b
                  WHERE ((b.execution_id = e.id) AND ((b.state NOT IN ('frozen'::text, 'closed'::text)) OR (b.held_bytes <> 0))))) OR (EXISTS ( SELECT 1
                   FROM ingress_reservations i
                  WHERE (i.execution_id = e.id))) OR (EXISTS ( SELECT 1
                   FROM operations o
                  WHERE (((o.resource_id = e.id) OR ((o.resource_id = e.deployment_id) AND (o.target_revision = e.revision)) OR (o.resource_id IN ( SELECT r.id
                           FROM app_runs r
                          WHERE (r.execution_id = e.id)))) AND ((o.state = 'pending'::text) OR (GREATEST(o.created, o.updated) >= (now() - '30 days'::interval)))))))))));
