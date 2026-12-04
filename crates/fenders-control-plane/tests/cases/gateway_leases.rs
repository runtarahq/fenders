//! The gateway's leases of the transfer allowance, against real PostgreSQL:
//! taken when a project has traffic, written down and brought to size by
//! the flush, and given back.
use super::*;
use fenders_control_plane::lease::{BLOCK, IDLE, LEAST};

/// An app that serves, its host name, and the key of its lease.
async fn serving(l: &Lab) -> (String, (String, String)) {
    let node = l.node("lease-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    (
        s(&route["hostname"]).to_owned(),
        (l.tenant.clone(), l.project.clone()),
    )
}

/// What the database says is leased, used and counted.
async fn written(l: &Lab) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT COALESCE(sum(held_bytes),0)::bigint FROM gateway_transfer_leases),
            (SELECT COALESCE(sum(bytes),0)::bigint FROM traffic_usage),
            (SELECT COALESCE(sum(requests),0)::bigint FROM traffic_usage)",
    )
    .fetch_one(&l.store.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn a_lease_is_taken_with_the_first_request_and_given_back_when_idle() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    assert_eq!(written(&l).await, (0, 0, 0));
    // Ten requests, 100 bytes each: one lease, taken by the first.
    for _ in 0..10 {
        let (_, request) = l.store.ingress_start(&host, 0).await.unwrap();
        l.store.ingress_finish(&request, Some(100)).await.unwrap();
    }
    assert_eq!(written(&l).await, (LEAST, 0, 0));
    assert_eq!(
        l.store.gateway.budgets.holds(&key),
        Some((LEAST - 1000, 0, 1000))
    );
    // The flush records what was used and takes it off the lease, which is
    // still more than half its size: nothing is asked.
    l.store.flush_gateway().await.unwrap();
    assert_eq!(written(&l).await, (LEAST - 1000, 1000, 10));
    assert_eq!(
        l.store.gateway.budgets.holds(&key),
        Some((LEAST - 1000, 0, 0))
    );
    // The usage report has them as used and as reserved.
    let usage = l.store.usage(&l.operator, &l.tenant, None).await.unwrap();
    assert_eq!(usage["transfer_allowance"]["bytes"], 1000);
    assert_eq!(usage["transfer_allowance"]["reserved_bytes"], LEAST - 1000);
    assert_eq!(
        usage["transfer_allowance"]["gateway_leased_bytes"],
        LEAST - 1000
    );
    // No request for a while: the lease is given back whole, and the flush
    // after that has forgotten the project.
    l.store.gateway.budgets.rewind(IDLE);
    l.store.flush_gateway().await.unwrap();
    assert_eq!(written(&l).await, (0, 1000, 10));
    l.store.flush_gateway().await.unwrap();
    assert_eq!(l.store.gateway.budgets.holds(&key), None);
    l.finish().await;
}

#[tokio::test]
async fn a_gateway_that_stops_gives_every_lease_back_and_forgets_its_session() {
    let l = Lab::new().await;
    let (host, _) = serving(&l).await;
    let (_, request) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&request, Some(40)).await.unwrap();
    l.store.flush_gateway().await.unwrap();
    let sessions = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM gateway_sessions")
            .fetch_one(&l.store.pool)
            .await
            .unwrap()
    };
    assert_eq!(sessions().await, 1);
    assert_eq!(written(&l).await, (LEAST - 40, 40, 1));
    let status = l.store.background_status(&l.operator).unwrap();
    assert_eq!(status["gateway"]["in_flight"], 0);
    l.store.close_gateway().await.unwrap();
    assert_eq!(written(&l).await, (0, 40, 1));
    assert_eq!(sessions().await, 0);
    // Nothing is left for the scheduler to charge as a dead session's.
    l.store.schedule().await.unwrap();
    assert_eq!(written(&l).await, (0, 40, 1));
    l.finish().await;
}

/// A process that did not flush for too long is taken for gone, and its
/// leases are charged. If it is there after all, it finds its lease gone
/// when it next flushes, and takes another: what it had leased was charged
/// once, conservatively, and nothing passes that is not leased again.
#[tokio::test]
async fn a_lease_charged_as_a_dead_sessions_is_taken_again_by_a_session_that_lives() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    let (_, request) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&request, Some(300)).await.unwrap();
    assert_eq!(written(&l).await, (LEAST, 0, 0));
    sqlx::query("UPDATE gateway_sessions SET seen=seen-interval '1 minute'")
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    // All of the lease is used, as far as anyone knows.
    assert_eq!(written(&l).await, (0, LEAST, 0));
    // The flush reconciles its leases, sees its row is gone, counts the
    // request without double-charging the 300 bytes already billed
    // conservatively, drops the lease in memory, and the next request takes
    // a fresh lease.
    l.store.flush_gateway().await.unwrap();
    assert_eq!(l.store.gateway.budgets.holds(&key), Some((0, 0, 0)));
    assert_eq!(written(&l).await, (0, LEAST, 1));
    let (_, next) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&next, Some(0)).await.unwrap();
    assert_eq!(l.store.gateway.budgets.holds(&key), Some((LEAST, 0, 0)));
    assert_eq!(written(&l).await, (LEAST, LEAST, 1));
    let conservative: i64 =
        sqlx::query_scalar("SELECT sum(conservative_bytes)::bigint FROM traffic_usage")
            .fetch_one(&l.store.pool)
            .await
            .unwrap();
    assert_eq!(conservative, LEAST);
    l.finish().await;
}

/// A request whose handling ended without saying what it passed (its
/// client went away, or its task was dropped) is charged all it reserved
/// of the lease, and counted once, whatever a late completion says.
#[tokio::test]
async fn a_request_with_no_outcome_is_charged_what_it_reserved_and_counted_once() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    let (_, request) = l.store.ingress_start(&host, 0).await.unwrap();
    assert_eq!(
        l.store.gateway.budgets.holds(&key),
        Some((LEAST - BLOCK, BLOCK, 0))
    );
    l.store.ingress_finish(&request, None).await.unwrap();
    assert_eq!(
        l.store.gateway.budgets.holds(&key),
        Some((LEAST - BLOCK, 0, BLOCK))
    );
    // A completion that comes late changes nothing.
    l.store.ingress_finish(&request, Some(5)).await.unwrap();
    l.store.flush_gateway().await.unwrap();
    assert_eq!(written(&l).await, (LEAST - BLOCK, BLOCK, 1));
    l.finish().await;
}

#[tokio::test]
async fn a_suspended_workspace_is_leased_nothing() {
    let l = Lab::new().await;
    let (_, key) = serving(&l).await;
    sqlx::query("UPDATE tenants SET lifecycle_state='suspended' WHERE id=$1")
        .bind(&l.tenant)
        .execute(&l.store.pool)
        .await
        .unwrap();
    assert!(!l.store.lease_extend(&key, 1, LEAST).await);
    assert_eq!(written(&l).await, (0, 0, 0));
    sqlx::query("UPDATE tenants SET lifecycle_state='active' WHERE id=$1")
        .bind(&l.tenant)
        .execute(&l.store.pool)
        .await
        .unwrap();
    // Refused once, it is not asked again until a flush has looked.
    assert!(!l.store.lease_extend(&key, 1, LEAST).await);
    l.store.flush_gateway().await.unwrap();
    assert!(l.store.lease_extend(&key, 1, LEAST).await);
    l.finish().await;
}

/// Two projects of a workspace have a lease each, of the one allowance.
#[tokio::test]
async fn the_leases_of_a_workspaces_projects_are_of_one_allowance() {
    let l = Lab::new().await;
    let (_, first) = serving(&l).await;
    let second = l
        .store
        .create_project(
            &l.operator,
            &l.tenant,
            serde_json::from_value(json!({"name":"second"})).unwrap(),
        )
        .await
        .unwrap();
    let second = (l.tenant.clone(), s(&second["id"]).to_owned());
    sqlx::query("UPDATE tenants SET transfer_bytes=$2 WHERE id=$1")
        .bind(&l.tenant)
        .bind(LEAST + 1000)
        .execute(&l.store.pool)
        .await
        .unwrap();
    assert!(l.store.lease_extend(&first, BLOCK, LEAST).await);
    // A thousand bytes are left: the second project's lease is those.
    assert!(!l.store.lease_extend(&second, BLOCK, LEAST).await);
    assert_eq!(l.store.gateway.budgets.holds(&second), Some((1000, 0, 0)));
    assert_eq!(written(&l).await.0, LEAST + 1000);
    l.finish().await;
}

/// The operator lowers a workspace's allowance below what this gateway has
/// leased of it and not used: the lease gives that back, in the same
/// transaction, and the lowering is made. What a request in flight reserved
/// stays held, and nothing more passes than the new allowance has.
#[tokio::test]
async fn lowering_an_allowance_takes_back_what_a_lease_holds_unused() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    let (_, done) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&done, Some(5000)).await.unwrap();
    l.store.flush_gateway().await.unwrap();
    let (_, flying) = l.store.ingress_start(&host, 0).await.unwrap();
    assert_eq!(written(&l).await.0, LEAST - 5000);
    // 5000 used, a block reserved: 6000 more is less than what is leased.
    let lower = |bytes: i64| {
        l.store.update_allowance(
            &l.operator,
            &l.tenant,
            serde_json::from_value(json!({"allowance":{"cpu_percent":400,"memory_mib":4096,"instances":4,"storage_bytes":20000000000_i64,"transfer_bytes":bytes}})).unwrap(),
        )
    };
    lower(5000 + BLOCK + 6000).await.unwrap();
    assert_eq!(written(&l).await.0, BLOCK, "only what is in flight is held");
    assert_eq!(l.store.gateway.budgets.holds(&key), Some((0, BLOCK, 0)));
    // The request in flight passes its block, and then what is left.
    let meter = fenders_control_plane::ingress::Meter::new(l.store.clone(), &flying);
    use fenders_control_plane::ingress::Way;
    assert!(meter.admit(Way::Out, BLOCK as usize + 6000).await);
    assert!(!meter.admit(Way::Out, 1).await);
    l.store
        .ingress_complete(&flying, Some(meter.passed().await), Some(200))
        .await
        .unwrap();
    l.store.flush_gateway().await.unwrap();
    let usage = l.store.usage(&l.operator, &l.tenant, None).await.unwrap();
    assert_eq!(
        usage["transfer_allowance"]["bytes"],
        5000 + BLOCK + 6000,
        "the allowance is met and not exceeded"
    );
    // Below what is used it is still refused, and the lease is as it was.
    let before = l.store.gateway.budgets.holds(&key);
    assert!(lower(100).await.is_err());
    assert_eq!(l.store.gateway.budgets.holds(&key), before);
    l.finish().await;
}

/// A request is admitted while a block of the allowance is left, and not
/// with less: that much is too little for a request to be worth admitting.
#[tokio::test]
async fn a_request_is_admitted_while_a_block_of_the_allowance_is_left() {
    let l = Lab::new().await;
    let (host, _) = serving(&l).await;
    let allow = |bytes: i64| {
        sqlx::query("UPDATE tenants SET transfer_bytes=$2 WHERE id=$1")
            .bind(&l.tenant)
            .bind(bytes)
            .execute(&l.store.pool)
    };
    allow(BLOCK - 1).await.unwrap();
    assert_eq!(
        l.store.ingress_start(&host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    allow(BLOCK).await.unwrap();
    // Refused once, the allowance is asked again from the next flush on.
    l.store.flush_gateway().await.unwrap();
    let (_, request) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&request, Some(10)).await.unwrap();
    // BLOCK - 10 left: less than a block.
    assert_eq!(
        l.store.ingress_start(&host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    l.finish().await;
}

/// Even when a reaped session has no new `used` bytes to flush, flushing still
/// reconciles all held in-memory leases against `gateway_transfer_leases` and
/// drops the lost lease so subsequent traffic cannot overshoot the allowance.
#[tokio::test]
async fn expired_session_with_no_used_bytes_loses_held_lease_on_flush() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    sqlx::query("UPDATE tenants SET transfer_bytes=$2 WHERE id=$1")
        .bind(&l.tenant)
        .bind(LEAST)
        .execute(&l.store.pool)
        .await
        .unwrap();
    let (_, req) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&req, Some(100)).await.unwrap();
    l.store.flush_gateway().await.unwrap();
    assert_eq!(written(&l).await, (LEAST - 100, 100, 1));
    // Session goes stale with no further requests (0 used bytes pending).
    sqlx::query("UPDATE gateway_sessions SET seen=seen-interval '1 minute'")
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    // Entire allowance (100 exact + LEAST-100 conservative = LEAST) is now used.
    assert_eq!(written(&l).await, (0, LEAST, 1));
    // Flushing with 0 pending used bytes must still detect the lost lease.
    l.store.flush_gateway().await.unwrap();
    assert_eq!(l.store.gateway.budgets.holds(&key), Some((0, 0, 0)));
    // Because the full allowance is exhausted, a new request must be refused.
    assert_eq!(
        l.store.ingress_start(&host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    l.finish().await;
}

/// Answering a lease recall while traffic was drawn in the same flush window
/// must not immediately re-lease bytes for that tenant in the same transaction.
#[tokio::test]
async fn recalled_lease_is_not_re_leased_in_the_same_flush() {
    let l = Lab::new().await;
    let (host, key) = serving(&l).await;
    let (_, req) = l.store.ingress_start(&host, 0).await.unwrap();
    l.store.ingress_finish(&req, Some(200)).await.unwrap();
    // Simulate another process recalling this session's lease while traffic
    // was active in the current flush window (so `drawn > 0`).
    sqlx::query("UPDATE gateway_transfer_leases SET recalled=true WHERE tenant_id=$1")
        .bind(&l.tenant)
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.flush_gateway().await.unwrap();
    assert_eq!(
        written(&l).await,
        (0, 200, 1),
        "recalled lease must stay at 0 held_bytes rather than re-leasing in the same flush"
    );
    assert_eq!(l.store.gateway.budgets.holds(&key), Some((0, 0, 0)));
    l.finish().await;
}

/// When concurrency is exhausted while per-minute rate still has room,
/// admission must refuse immediately instead of stalling 2 seconds in `grow_share`.
#[tokio::test]
async fn grow_share_refuses_promptly_when_concurrency_is_exhausted_with_rate_room() {
    let l = Lab::new().await;
    let (host, _) = serving(&l).await;
    sqlx::query(
        "UPDATE tenants SET http_concurrent_requests=1, http_requests_per_minute=60 WHERE id=$1",
    )
    .bind(&l.tenant)
    .execute(&l.store.pool)
    .await
    .unwrap();
    // Prime the gate and occupy the single concurrent slot.
    let (_, first) = l.store.ingress_start(&host, 0).await.unwrap();
    let started = std::time::Instant::now();
    let err = l.store.ingress_start(&host, 0).await.unwrap_err();
    let elapsed = started.elapsed();
    assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "expected prompt refusal when concurrency room is 0, waited {elapsed:?}"
    );
    l.store.ingress_finish(&first, Some(0)).await.unwrap();
    l.finish().await;
}
