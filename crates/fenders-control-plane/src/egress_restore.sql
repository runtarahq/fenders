-- Called only inside restore activation after explicit external fencing.
-- Unknown post-backup grants cannot be reconstructed from a restored snapshot.
WITH grants AS MATERIALIZED (
    SELECT * FROM execution_egress_budgets WHERE state<>'closed' FOR UPDATE
), charged AS (
    INSERT INTO egress_allowance_usage(execution_id,tenant_id,project_id,period,bytes,conservative_bytes)
    SELECT execution_id,tenant_id,project_id,period,held_bytes,held_bytes FROM grants
    ON CONFLICT(execution_id,period) DO UPDATE SET
        bytes=egress_allowance_usage.bytes+excluded.bytes,
        conservative_bytes=egress_allowance_usage.conservative_bytes+excluded.conservative_bytes
    RETURNING execution_id
)
UPDATE execution_egress_budgets g
SET state='closed',closure='restore-conservative',closed_at=now(),held_bytes=0,expires=NULL,updated=now()
FROM charged c WHERE g.execution_id=c.execution_id;

-- Conservatively settle any gateway transfer leases and remaining ingress
-- reservations from before the restore so held allowance is neither leaked nor
-- silently forgiven across a restore boundary.
DO $gateway_restore$ BEGIN
 IF to_regclass('gateway_transfer_leases') IS NOT NULL THEN
  WITH leases AS (
      DELETE FROM gateway_transfer_leases RETURNING tenant_id, project_id, period, held_bytes
  )
  INSERT INTO traffic_usage(tenant_id, project_id, period, bytes, conservative_bytes)
  SELECT tenant_id, project_id, period, sum(held_bytes)::bigint, sum(held_bytes)::bigint
  FROM leases
  WHERE held_bytes > 0
  GROUP BY tenant_id, project_id, period
  ON CONFLICT(tenant_id, project_id, period) DO UPDATE SET
      bytes = traffic_usage.bytes + excluded.bytes,
      conservative_bytes = traffic_usage.conservative_bytes + excluded.conservative_bytes;
 END IF;
END $gateway_restore$;

WITH res AS (
    DELETE FROM ingress_reservations RETURNING tenant_id, project_id, period, bytes
)
INSERT INTO traffic_usage(tenant_id, project_id, period, bytes, conservative_bytes)
SELECT tenant_id, project_id, period, sum(bytes)::bigint, sum(bytes)::bigint
FROM res
WHERE bytes > 0
GROUP BY tenant_id, project_id, period
ON CONFLICT(tenant_id, project_id, period) DO UPDATE SET
    bytes = traffic_usage.bytes + excluded.bytes,
    conservative_bytes = traffic_usage.conservative_bytes + excluded.conservative_bytes;
