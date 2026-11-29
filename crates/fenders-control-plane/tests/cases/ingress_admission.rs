use super::*;

#[tokio::test]
async fn a_workspaces_request_limits_are_its_plans_and_admission_is_audited_once_a_minute() {
    let l = Lab::new().await;
    let node = l.node("rate-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let hostname = s(&route["hostname"]);
    let audited = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit WHERE action='ingress.admit'")
            .fetch_one(&l.store.pool)
            .await
            .unwrap()
    };
    let limits = |concurrent: i64, rate: i64| {
        l.store.update_http_limits(
            &l.operator,
            &l.tenant,
            json!({"concurrent_requests":concurrent,"requests_per_minute":rate}),
        )
    };
    // Until an operator says otherwise: 16 at once, 600 a minute.
    let usage = l.store.usage(&l.operator, &l.tenant, None).await.unwrap();
    assert_eq!(
        usage["http_limits"],
        json!({"concurrent_requests":16,"requests_per_minute":600})
    );
    for bad in [
        json!({"concurrent_requests":0,"requests_per_minute":10}),
        json!({"concurrent_requests":10,"requests_per_minute":0}),
        json!({"concurrent_requests":10}),
    ] {
        assert!(
            l.store
                .update_http_limits(&l.operator, &l.tenant, bad)
                .await
                .is_err()
        );
    }

    // Three a minute: the last slot goes to one of two that ask together,
    // and finishing a request does not give its slot back.
    limits(16, 3).await.unwrap();
    let first = l.store.ingress_start(hostname, 0).await.unwrap().1;
    let second = l.store.ingress_start(hostname, 0).await.unwrap().1;
    let (a, b) = tokio::join!(
        l.store.ingress_start(hostname, 0),
        l.store.ingress_start(hostname, 0)
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    let (accepted, refused) = if a.is_ok() { (a, b) } else { (b, a) };
    assert_eq!(refused.unwrap_err().status, StatusCode::TOO_MANY_REQUESTS);
    for lease in [first, second, accepted.unwrap().1] {
        l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    }
    assert!(
        l.store.ingress_start(hostname, 0).await.is_err(),
        "finishing does not reset the rate window"
    );
    // Admission was audited once for the minute, not once a request; each
    // request has its own usage. The audit row is written by a flush.
    assert_eq!(audited().await, 0);
    l.store.flush_gateway().await.unwrap();
    assert_eq!(audited().await, 1);
    assert_eq!(
        l.store.usage(&l.operator, &l.tenant, None).await.unwrap()["ingress_month"]["requests"],
        3
    );
    // A minute on, the window has passed: admitted again, and audited again.
    l.store.http_rates.advance(61);
    let lease = l.store.ingress_start(hostname, 0).await.unwrap().1;
    l.store.flush_gateway().await.unwrap();
    assert_eq!(audited().await, 2);

    // Two at once: a third is refused while two are in flight, whatever the
    // rate allows, and admitted when one has ended.
    limits(2, 1000).await.unwrap();
    let held = l.store.ingress_start(hostname, 0).await.unwrap().1;
    assert_eq!(
        l.store.ingress_start(hostname, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    let after = l.store.ingress_start(hostname, 0).await.unwrap().1;
    for lease in [held, after] {
        l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    }
    l.finish().await;
}

/// A request for a host name that is nobody's, or of a workspace that has
/// had its requests for the minute, is refused without the lock every
/// mutation takes: a flood of them queues nothing behind it.
#[tokio::test]
async fn requests_that_cannot_be_admitted_are_refused_without_the_mutation_lock() {
    let l = Lab::new().await;
    let node = l.node("gate-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let hostname = s(&route["hostname"]).to_owned();
    sqlx::query("UPDATE tenants SET http_requests_per_minute=2 WHERE id=$1")
        .bind(&l.tenant)
        .execute(&l.store.pool)
        .await
        .unwrap();
    // Two are admitted; the workspace has then had its minute's requests.
    for _ in 0..2 {
        let (_, lease) = l.store.ingress_start(&hostname, 0).await.unwrap();
        l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    }

    // Someone else holds the lock all mutations take, for as long as this
    // test goes on: an admission that needed it would wait five seconds and
    // fail with a conflict.
    let mut holder = l.store.pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(184923781)")
        .execute(&mut *holder)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    for _ in 0..50 {
        assert_eq!(
            l.store
                .ingress_start("nobody.apps.test", 0)
                .await
                .unwrap_err()
                .status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            l.store
                .ingress_start(&hostname, 0)
                .await
                .unwrap_err()
                .status,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "refusals waited for the mutation lock: {:?}",
        started.elapsed()
    );
    sqlx::query("SELECT pg_advisory_unlock(184923781)")
        .execute(&mut *holder)
        .await
        .unwrap();
    drop(holder);
    l.finish().await;
}

/// What a request costs is read by the operator: the transactions this
/// process made under the mutation lock, and what its gateway admitted and
/// refused.
#[tokio::test]
async fn the_status_counts_locked_transactions_and_admissions() {
    let l = Lab::new().await;
    let node = l.node("count-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let hostname = s(&route["hostname"]);
    let status = || l.store.background_status(&l.operator).unwrap();
    // The first request after the app was brought up opens its gate, which
    // bringing it up closed, and takes the project's lease.
    let lease = l.store.ingress_start(hostname, 0).await.unwrap().1;
    l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    let before = status();
    for _ in 0..3 {
        let lease = l.store.ingress_start(hostname, 0).await.unwrap().1;
        l.store.ingress_finish(&lease, Some(0)).await.unwrap();
    }
    assert!(l.store.ingress_start("nobody.apps.test", 0).await.is_err());
    let after = status();
    let grew = |part: &str, name: &str| n(&after[part][name]) - n(&before[part][name]);
    assert_eq!(grew("gateway", "admitted"), 3);
    assert_eq!(grew("gateway", "refused"), 1);
    // The app serves: its requests are admitted and settled in memory,
    // with no transaction under the lock, and so is the refusal of a host
    // name that is nobody's.
    assert_eq!(grew("gateway", "cold"), 0);
    assert_eq!(grew("database", "locked_transactions"), 0);
    assert!(after["database"]["lock_wait_ms"].is_u64());
    // A key is told nothing of it.
    let (key, _) = l.credential("viewer", None).await;
    assert!(l.store.background_status(&key).is_err());
    l.finish().await;
}

/// A request to an app that serves is admitted from what the gateway knows
/// in memory, and a change this process makes is seen by the next one:
/// what was known before it is not believed after it.
#[tokio::test]
async fn warm_admission_sees_a_change_at_the_next_request() {
    let l = Lab::new().await;
    let node = l.node("warm-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let hostname = s(&route["hostname"]);
    let held = l.store.ingress_start(hostname, 0).await.unwrap().1;
    // Warm: a second request at once is admitted in memory.
    let cold = || n(&l.store.background_status(&l.operator).unwrap()["gateway"]["cold"]);
    let before = cold();
    let second = l.store.ingress_start(hostname, 0).await.unwrap().1;
    assert_eq!(cold(), before);
    l.store.ingress_finish(&second, Some(0)).await.unwrap();
    // One at a time from now: with one in flight, the next is refused.
    l.store
        .update_http_limits(
            &l.operator,
            &l.tenant,
            json!({"concurrent_requests":1,"requests_per_minute":1000}),
        )
        .await
        .unwrap();
    assert_eq!(
        l.store.ingress_start(hostname, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    l.store.ingress_finish(&held, Some(0)).await.unwrap();
    let third = l.store.ingress_start(hostname, 0).await.unwrap().1;
    l.store.ingress_finish(&third, Some(0)).await.unwrap();
    // Its node is not heard from: the scheduler marks the execution
    // unreachable, and the next request finds nothing serving.
    sqlx::query("UPDATE nodes SET last_seen=now()-interval '1 minute'")
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!(
        l.store.ingress_start(hostname, 0).await.unwrap_err().status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    l.finish().await;
}

/// A heartbeat or a scheduler pass that changes nothing of what decides
/// whether an app serves leaves what the gateway knows be; one that does
/// makes it be read again.
#[tokio::test]
async fn only_a_change_to_what_serves_makes_the_gateway_read_again() {
    let l = Lab::new().await;
    let node = l.node("epoch-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    l.store.schedule().await.unwrap();
    let epoch = || l.store.gateway.gates.epoch();
    let before = epoch();
    // The same report again, and a pass with nothing to do.
    l.report(&node, &all[0], "running", 2).await;
    l.store.schedule().await.unwrap();
    assert_eq!(epoch(), before);
    let hostname = s(&route["hostname"]);
    let request = l.store.ingress_start(hostname, 0).await.unwrap().1;
    l.store.ingress_finish(&request, Some(0)).await.unwrap();
    // The run stopped: that changes what serves.
    l.report(&node, &all[0], "exited", 3).await;
    assert!(epoch() > before);
    l.finish().await;
}

#[tokio::test]
async fn gateway_rejects_smuggled_hosts_and_obfuscated_reserved_paths() {
    let l = Lab::new().await;
    let gateway = api::gateway(api::ApiState {
        store: l.store.clone(),
        domain: "apps.test".into(),
        tls: None,
    });

    for bad_host in [
        "app.apps.test:/admin?x=",
        "evil.test/x@app.apps.test",
        "app.apps.test:",
        "app.apps.test:0",
        "app.apps.test:99999",
        "app.apps.test:80/foo",
        "app..apps.test",
    ] {
        let resp = gateway
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/hello")
                    .header("host", bad_host)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "host={bad_host}");
    }

    for reserved in [
        "/_fenders",
        "/_fenders/",
        "/_fenders/ws/message",
        "//_fenders/ws/message",
        "/%5ffenders/ws/message",
        "/%5Ffenders/ws/message",
        "/a/../_fenders/ws/message",
        "/./_fenders/ws/message",
        "/_FENDERS/ws/message",
    ] {
        let resp = gateway
            .clone()
            .oneshot(
                Request::builder()
                    .uri(reserved)
                    .header("host", "app.apps.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path={reserved}");
    }
    l.finish().await;
}

#[tokio::test]
async fn spoofed_websocket_upgrade_rejected_before_db_and_split_control_lists_open_sockets() {
    let l = Lab::new().await;
    let gateway = api::gateway(api::ApiState {
        store: l.store.clone(),
        domain: "apps.test".into(),
        tls: None,
    });

    // A spoofed `Upgrade: websocket` without valid WebSocket handshake headers
    // must be rejected as 400 Bad Request before touching the database.
    let resp = gateway
        .oneshot(
            Request::builder()
                .uri("/ws")
                .header("host", "nonexistent.apps.test")
                .header("upgrade", "websocket")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Split-mode control plane (`Serves::Control`) reports live edge WebSockets
    // from PostgreSQL (`app_http_runs` joined with active `gateway_sessions`).
    let node = l.node("ws-worker").await;
    let _ = node;
    let route = l.web_app("wsapp", "apps.test").await;
    let app_id = s(&route["app_id"]).to_owned();
    sqlx::query("UPDATE apps SET configuration=configuration||'{\"websocket\":true}' WHERE id=$1")
        .bind(&app_id)
        .execute(&l.store.pool)
        .await
        .unwrap();
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(fenders_control_plane::store::Serves::Edge);
    edge.flush_gateway().await.unwrap();
    let conn_id = uid();
    edge.websocket_opened(&conn_id, &app_id, "/chat")
        .await
        .unwrap();

    let control = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(fenders_control_plane::store::Serves::Control);
    let listed = control
        .app_websocket(&l.operator, &l.tenant, &l.project, &app_id)
        .await
        .unwrap();
    assert_eq!(listed["enabled"], true);
    assert_eq!(listed["open"], 1);
    assert_eq!(listed["connections"][0]["id"], conn_id);
    assert_eq!(listed["connections"][0]["path"], "/chat");

    // Failed push refund (`unspend`) preserves available transfer lease bytes.
    let budgets = fenders_control_plane::lease::Budgets::default();
    let key = (l.tenant.clone(), l.project.clone());
    budgets.granted(&key, "2026-11-01", 1024, 1024);
    assert!(budgets.spend(&key, 600));
    assert!(!budgets.spend(&key, 600));
    budgets.unspend(&key, 600);
    assert!(budgets.spend(&key, 600));

    l.finish().await;
}
