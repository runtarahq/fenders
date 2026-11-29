//! A control process and an edge on one database: the edge serves the
//! gateway and the run channel, the control process decides from what the
//! edge says its exchange sees.
use super::*;
use fenders_control_plane::run_channel::{self, RunChannel};
use fenders_control_plane::store::Serves;

#[tokio::test]
async fn the_control_process_decides_from_what_the_edge_writes_of_its_exchange() {
    use fenders_control_plane::http_exchange::{frame, unframe};
    let channel = || RunChannel::new("https://edge.test:9093", "fixture ca".into(), None).unwrap();
    let mut l = Lab::new().await;
    l.store = l
        .store
        .clone()
        .with_run_channel(channel())
        .serving(Serves::Control);
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .with_run_channel(channel())
        .serving(Serves::Edge);
    let node = l.node("worker").await;
    approve_component(&l, &node, true, true).await;
    let (app, version) = define_app(&l, "split").await;
    l.http_trigger(&app, true, true, "enable-http").await;
    l.release(&app, &version, "first").await;
    l.store.schedule().await.unwrap();
    let e = l.execution(s(&l.http(&app).await["execution_id"])).await;
    let (id, generation) = (s(&e["id"]).to_owned(), n(&e["generation"]));
    l.report(&node, &e, "running", 1).await;
    l.store.schedule().await.unwrap();
    assert_eq!(l.http(&app).await["state"], "starting");

    // The shim asks the edge for requests. The control process learns it
    // once the edge has flushed, and the app serves.
    let bearer = s(&l
        .store
        .assignment(s(&node["id"]), &id, generation)
        .await
        .unwrap()["spec"]["channel"]["credential"])
    .to_owned();
    let router = run_channel::router(edge.clone());
    let post = |path: String, body: axum::body::Bytes| {
        let (router, bearer) = (router.clone(), bearer.clone());
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("Authorization", format!("Bearer {bearer}"))
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            (
                status,
                axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap(),
            )
        }
    };
    let next = tokio::spawn(post(
        format!("/run/{id}/{generation}/v1/run/http/next"),
        Default::default(),
    ));
    while !edge.exchange.ready(&id) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // The control process's own exchange saw nothing.
    assert!(!l.store.exchange.ready(&id));
    l.store.schedule().await.unwrap();
    assert_eq!(l.http(&app).await["state"], "starting", "not flushed yet");
    edge.flush_gateway().await.unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!(l.http(&app).await["state"], "serving");

    // A request through the edge reaches the shim that asked the edge.
    let host = format!("app-{app}.apps.test");
    let (_, lease) = edge.ingress_start(&host, 0).await.unwrap();
    let offered = {
        let edge = edge.clone();
        let lease = lease.clone();
        tokio::spawn(async move {
            edge.exchange
                .offer(
                    &app,
                    &lease,
                    fenders_control_plane::http_exchange::Message {
                        head: json!({"id":lease,"method":"GET","path":"/","headers":{}}),
                        body: Default::default(),
                    },
                    std::time::Duration::from_secs(5),
                    std::time::Duration::from_secs(5),
                )
                .await
        })
    };
    let (status, taken) = next.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (head, _) = unframe(&taken).unwrap();
    assert_eq!(head["id"], lease);
    // While it has the request, the control process counts the execution
    // busy, from what the edge wrote.
    edge.flush_gateway().await.unwrap();
    let busy: bool =
        sqlx::query_scalar("SELECT busy FROM gateway_observations WHERE key=$1 AND kind='taker'")
            .bind(&id)
            .fetch_one(&l.store.pool)
            .await
            .unwrap();
    assert!(busy);
    let (status, _) = post(
        format!("/run/{id}/{generation}/v1/run/http/response/{lease}"),
        frame(&json!({"status":204,"headers":{}}), b""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(matches!(
        offered.await.unwrap(),
        fenders_control_plane::http_exchange::Offer::Answered(_)
    ));
    edge.ingress_complete(&lease, Some(0), Some(204))
        .await
        .unwrap();
    // An edge that stops leaves nothing for the control process to read.
    edge.close_gateway().await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM gateway_observations")
        .fetch_one(&l.store.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    l.finish().await;
}

/// The operator lowers a workspace's allowance below what an edge leases
/// of it: the control process recalls the lease, the edge gives back what
/// is unreserved at its next flush, and the lowering is made.
#[tokio::test]
async fn an_allowance_is_lowered_below_an_edges_lease_once_the_edge_gives_it_back() {
    use fenders_control_plane::lease::{BLOCK, LEAST};
    let l = Lab::new().await;
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge);
    let node = l.node("lease-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let host = s(&route["hostname"]);
    // The edge takes a lease with its first request, and keeps a request
    // in flight.
    let (_, flying) = edge.ingress_start(host, 0).await.unwrap();
    edge.flush_gateway().await.unwrap();
    let leased = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE(sum(held_bytes),0)::bigint FROM gateway_transfer_leases",
        )
        .fetch_one(&l.store.pool)
        .await
        .unwrap()
    };
    assert_eq!(leased().await, LEAST);
    // The edge flushes as it does, every 100 ms here.
    let flushing = {
        let edge = edge.clone();
        tokio::spawn(async move {
            loop {
                edge.flush_gateway().await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
    };
    l.store
        .update_allowance(
            &l.operator,
            &l.tenant,
            serde_json::from_value(json!({"allowance":{"cpu_percent":400,"memory_mib":4096,"instances":4,"storage_bytes":20000000000_i64,"transfer_bytes":BLOCK + 100}})).unwrap(),
        )
        .await
        .unwrap();
    flushing.abort();
    // What the request in flight reserved is still held; nothing else.
    assert_eq!(leased().await, BLOCK);
    edge.ingress_finish(&flying, Some(10)).await.unwrap();
    l.finish().await;
}

/// What one process changes of what decides whether an app serves, another
/// hears: its gateway reads what it knows again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edge_hears_what_another_process_changes() {
    let l = Lab::new().await;
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge);
    let listening = {
        let edge = edge.clone();
        tokio::spawn(async move { edge.listen_for_gates().await })
    };
    let epoch = || edge.gateway.gates.epoch();
    // Listening: it has heard nothing yet, and reads everything again.
    let mut before = epoch();
    for _ in 0..100 {
        if epoch() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    before = before.max(epoch());
    // Another process changes a workspace's limits.
    l.store
        .update_http_limits(
            &l.operator,
            &l.tenant,
            json!({"concurrent_requests":3,"requests_per_minute":30}),
        )
        .await
        .unwrap();
    for _ in 0..100 {
        if epoch() > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(epoch() > before, "heard");
    listening.abort();
    l.finish().await;
}

/// A WebSocket connection's row is swept by the session that holds it, or
/// when that session is gone: not by another edge, which does not hold it.
#[tokio::test]
async fn an_edge_sweeps_only_its_own_and_dead_sessions_websocket_rows() {
    let l = Lab::new().await;
    let node = l.node("ws-worker").await;
    approve_component(&l, &node, true, true).await;
    let (app, version) = define_app(&l, "sockets").await;
    l.http_trigger(&app, true, true, "enable-http").await;
    l.release(&app, &version, "first").await;
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge);
    edge.flush_gateway().await.unwrap();
    let (live, dead) = (uid(), uid());
    sqlx::query("INSERT INTO gateway_sessions(id) VALUES($1)")
        .bind(&live)
        .execute(&l.store.pool)
        .await
        .unwrap();
    let row = |id: String, session: Option<String>| {
        let (pool, app) = (l.store.pool.clone(), app.clone());
        async move {
            sqlx::query("INSERT INTO app_http_runs(id,tenant_id,project_id,app_id,release_id,method,path,state,started_at,websocket,session_id,created) SELECT $1,a.tenant_id,a.project_id,a.id,COALESCE(a.active_release_id,a.target_release_id),'GET','/','running',clock_timestamp(),'{}'::jsonb,$3,now()-interval '2 minutes' FROM apps a WHERE a.id=$2")
                .bind(id)
                .bind(app)
                .bind(session)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    let (mine, others, gone) = (uid(), uid(), uid());
    row(mine.clone(), Some(edge.gateway.session().to_owned())).await;
    row(others.clone(), Some(live)).await;
    row(gone.clone(), Some(dead)).await;
    edge.websocket_sweep().await.unwrap();
    let finished = |id: String| {
        let pool = l.store.pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(
                "SELECT finished_at IS NOT NULL FROM app_http_runs WHERE id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert!(finished(mine).await, "its own, which it does not hold");
    assert!(!finished(others).await, "another live edge's");
    assert!(finished(gone).await, "a session that is gone");
    l.finish().await;
}

/// Two edges serve one workspace: each admits against its share of the
/// workspace's limits, the shares follow what each uses, and together they
/// never admit more than the limit.
#[tokio::test]
async fn two_edges_hold_a_workspaces_limits_between_them() {
    let l = Lab::new().await;
    let edge = || {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
    };
    let (a, b) = (edge(), edge());
    let node = l.node("share-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    l.store
        .update_http_limits(
            &l.operator,
            &l.tenant,
            json!({"concurrent_requests":4,"requests_per_minute":1000}),
        )
        .await
        .unwrap();
    let host = s(&route["hostname"]);
    let share = |edge: &Store| edge.gateway.shares.of(&l.tenant).map(|s| s.concurrent);
    // Alone, the first edge takes the whole limit.
    let mut held_a = Vec::new();
    for _ in 0..2 {
        held_a.push(a.ingress_start(host, 0).await.unwrap().1);
    }
    assert_eq!(share(&a), Some(4));
    // The second finds nothing left, and is refused.
    assert_eq!(
        b.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(share(&b), Some(0));
    // At their flushes they share what is not used: the first keeps its two
    // and half of the two left, the second the other.
    a.flush_gateway().await.unwrap();
    assert_eq!(share(&a), Some(3));
    b.flush_gateway().await.unwrap();
    assert_eq!(share(&b), Some(1));
    let held_b = b.ingress_start(host, 0).await.unwrap().1;
    assert_eq!(
        b.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    held_a.push(a.ingress_start(host, 0).await.unwrap().1);
    assert_eq!(
        a.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS
    );
    // Four in flight between them, and no more.
    let shares: i64 = sqlx::query_scalar(
        "SELECT sum(concurrent)::bigint FROM edge_limit_shares WHERE tenant_id=$1",
    )
    .bind(&l.tenant)
    .fetch_one(&l.store.pool)
    .await
    .unwrap();
    assert!(shares <= 4);
    // One edge goes away: its share is freed, and the other takes it.
    for request in held_a {
        a.ingress_finish(&request, Some(0)).await.unwrap();
    }
    a.close_gateway().await.unwrap();
    b.flush_gateway().await.unwrap();
    assert_eq!(share(&b), Some(4));
    b.ingress_finish(&held_b, Some(0)).await.unwrap();
    l.finish().await;
}

/// Registered edges own apps: the scheduler gives each app to the live edge
/// with the fewest, an edge serves only its own, and the apps of one that
/// drains go to another.
#[tokio::test]
async fn the_scheduler_gives_apps_to_live_edges_and_each_serves_its_own() {
    let l = Lab::new().await;
    let register = |name: &'static str, pin: char| {
        let (store, operator) = (l.store.clone(), l.operator.clone());
        async move {
            store
                .register_edge_keyed(
                    &operator,
                    json!({"name":name,"cert_sha256":pin.to_string().repeat(64),"endpoint":format!("https://{name}.internal:9444")}),
                    None,
                )
                .await
                .unwrap()
        }
    };
    let (first, second) = (register("edge-a", 'a').await, register("edge-b", 'b').await);
    let edge = |row: &Value| {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
            .as_edge(s(&row["id"]).to_owned())
    };
    let (a, b) = (edge(&first), edge(&second));
    // Neither is live until it has flushed: no app is placed.
    let node = l.node("owned-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let owner = || async {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT (SELECT edge_id FROM app_edges WHERE app_id=$1)",
        )
        .bind(s(&route["app_id"]))
        .fetch_one(&l.store.pool)
        .await
        .unwrap()
    };
    assert_eq!(owner().await, None);
    a.flush_gateway().await.unwrap();
    b.flush_gateway().await.unwrap();
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let owned_by = owner().await.unwrap();
    let (mine, other) = if owned_by == s(&first["id"]) {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let host = s(&route["hostname"]);
    let request = mine.ingress_start(host, 0).await.unwrap().1;
    mine.ingress_finish(&request, Some(0)).await.unwrap();
    assert_eq!(
        other.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::MISDIRECTED_REQUEST
    );
    // The map a balancer may route by.
    let routes = l
        .store
        .edge_routes(&l.operator, Default::default())
        .await
        .unwrap();
    assert_eq!(routes["items"][0]["hostname"], route["hostname"]);
    assert_eq!(routes["items"][0]["edge_id"], owned_by.as_str());
    // The owner drains: the app goes to the other edge.
    l.store
        .edge_mode_keyed(&l.operator, &owned_by, json!({"draining":true}), None)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    let moved = owner().await.unwrap();
    assert_ne!(moved, owned_by);
    // Each edge hears of the move, as its listener would; the shares of
    // the workspace's limits follow at their flushes.
    a.gateway.gates.changed();
    b.gateway.gates.changed();
    assert_eq!(
        other.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::TOO_MANY_REQUESTS,
        "the other edge holds the workspace's limit until it flushes"
    );
    mine.flush_gateway().await.unwrap();
    other.flush_gateway().await.unwrap();
    let request = other.ingress_start(host, 0).await.unwrap().1;
    other.ingress_finish(&request, Some(0)).await.unwrap();
    assert_eq!(
        mine.ingress_start(host, 0).await.unwrap_err().status,
        StatusCode::MISDIRECTED_REQUEST
    );
    // Drained and owning nothing, it may be deleted.
    l.store
        .delete_edge(&l.operator, &owned_by, "delete-edge")
        .await
        .unwrap();
    l.finish().await;
}

/// A request of an app another edge owns is passed to that edge over mutual
/// TLS, and answered as if it had come there: a client's on the gateway,
/// and a shim's asking for requests on the run channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_edge_passes_another_edges_requests_to_it() {
    use fenders_control_plane::{forward::Forwarder, pki};
    use std::collections::BTreeMap;
    let l = Lab::new().await;
    let certs = tempfile::tempdir().unwrap();
    let pins = pki::create(
        certs.path(),
        &BTreeMap::from([
            ("owner".into(), vec!["127.0.0.1".into()]),
            ("passer".into(), vec!["127.0.0.1".into()]),
        ]),
    )
    .unwrap();
    let file = |name: &str| certs.path().join(name);
    // The owner's internal port, on a real socket.
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = port.local_addr().unwrap();
    let register = |name: &'static str, endpoint: String| {
        let (store, operator, pin) = (
            l.store.clone(),
            l.operator.clone(),
            s(&pins[name]).to_owned(),
        );
        async move {
            s(&store
                .register_edge_keyed(
                    &operator,
                    json!({"name":format!("edge-{name}"),"cert_sha256":pin,"endpoint":endpoint}),
                    None,
                )
                .await
                .unwrap()["id"])
            .to_owned()
        }
    };
    let owner_id = register("owner", format!("https://127.0.0.1:{}", address.port())).await;
    let passer_id = register("passer", "https://127.0.0.1:1".into()).await;
    let edge = |id: &str, name: &str| {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
            .as_edge(id.to_owned())
            .with_forwarder(
                Forwarder::new(
                    &file("ca.pem"),
                    &file(&format!("{name}.pem")),
                    &file(&format!("{name}.key")),
                )
                .unwrap(),
            )
            .with_run_channel(
                RunChannel::new("https://edges.test:9093", "fixture ca".into(), None).unwrap(),
            )
    };
    let (owner, passer) = (edge(&owner_id, "owner"), edge(&passer_id, "passer"));
    let state = |store: &Store| api::ApiState {
        store: store.clone(),
        domain: "apps.test".into(),
        tls: None,
    };
    let config = fenders_control_plane::transport::server_config(
        &file("owner.pem"),
        &file("owner.key"),
        Some(&file("ca.pem")),
    )
    .unwrap();
    let serving = tokio::spawn(fenders_control_plane::stream_listener::serve(
        port,
        config,
        fenders_control_plane::forward::router(state(&owner)),
        std::future::pending(),
    ));
    // Only the owner is live: the app is placed on it.
    owner.flush_gateway().await.unwrap();
    let node = l.node("forward-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    passer.flush_gateway().await.unwrap();
    let app = s(&route["app_id"]).to_owned();
    let e = &all[0];
    let (id, generation) = (s(&e["id"]).to_owned(), n(&e["generation"]));
    let bearer = s(&l
        .store
        .clone()
        .with_run_channel(
            RunChannel::new("https://edges.test:9093", "fixture ca".into(), None).unwrap(),
        )
        .assignment(s(&node["id"]), &id, generation)
        .await
        .unwrap()["spec"]["channel"]["credential"])
    .to_owned();
    // The shim asks the passer for requests: passed to the owner, where it
    // waits.
    let asking = {
        let (router, bearer, path) = (
            run_channel::router(passer.clone()),
            bearer.clone(),
            format!("/run/{id}/{generation}/v1/run/http/next"),
        );
        tokio::spawn(async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("Authorization", format!("Bearer {bearer}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            (
                status,
                axum::body::to_bytes(response.into_body(), 1 << 20)
                    .await
                    .unwrap(),
            )
        })
    };
    for _ in 0..200 {
        if owner.exchange.ready(&id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        owner.exchange.ready(&id),
        "the shim's ask reached the owner"
    );
    assert!(!passer.exchange.ready(&id));
    // A client asks the passer: passed to the owner, which offers it to the
    // shim that asked.
    let client = {
        let gateway = api::gateway(state(&passer));
        let host = s(&route["hostname"]).to_owned();
        tokio::spawn(async move {
            gateway
                .oneshot(
                    Request::builder()
                        .uri("/hello?x=1")
                        .header("Host", host)
                        .body(Body::from("asked"))
                        .unwrap(),
                )
                .await
                .unwrap()
        })
    };
    let (status, taken) = asking.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    let (head, rest) = fenders_control_plane::http_exchange::unframe(&taken).unwrap();
    assert_eq!(head["path"], "/hello?x=1");
    assert_eq!(&rest[..], b"asked");
    // The shim answers, through the passer too.
    let answered = run_channel::router(passer.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/run/{id}/{generation}/v1/run/http/response/{}",
                    s(&head["id"])
                ))
                .header("Authorization", format!("Bearer {bearer}"))
                .body(Body::from(fenders_control_plane::http_exchange::frame(
                    &json!({"status":201,"headers":{"content-type":"text/plain"}}),
                    b"made",
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(answered.status(), StatusCode::OK);
    let response = client.await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(
        &axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap()[..],
        b"made"
    );
    // Admitted and counted by the owner, not the passer.
    assert_eq!(owner.gateway.gates.in_flight_of(&l.tenant), 0);
    assert!(owner.gateway.shares.of(&l.tenant).is_some());
    assert!(passer.gateway.shares.of(&l.tenant).is_none());
    let _ = app;
    serving.abort();
    l.finish().await;
}

/// An edge new to a workspace's traffic, while another holds the whole of
/// its limits and uses little, waits for its share rather than refusing:
/// the other gives back at its flush.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_waits_for_a_share_the_workspace_has_room_for() {
    let l = Lab::new().await;
    let edge = || {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
    };
    let (a, b) = (edge(), edge());
    let node = l.node("wait-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let host = s(&route["hostname"]).to_owned();
    // The first edge takes the whole limit, and holds one request.
    let held = a.ingress_start(&host, 0).await.unwrap().1;
    a.flush_gateway().await.unwrap();
    b.flush_gateway().await.unwrap();
    // The first flushes in a moment, as it does every second.
    let flushing = {
        let a = a.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            a.flush_gateway().await.unwrap();
        })
    };
    let started = std::time::Instant::now();
    let request = b.ingress_start(&host, 0).await.unwrap().1;
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    flushing.await.unwrap();
    b.ingress_finish(&request, Some(0)).await.unwrap();
    a.ingress_finish(&held, Some(0)).await.unwrap();
    l.finish().await;
}

/// When an app's serving execution changes, the edge holding its queue
/// hears it and tells the asks waiting there to ask again: the execution
/// taken over from takes nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edge_hears_a_takeover_and_sends_waiting_asks_back() {
    let l = Lab::new().await;
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge);
    let listening = {
        let edge = edge.clone();
        tokio::spawn(async move { edge.listen_for_gates().await })
    };
    let node = l.node("takeover-worker").await;
    approve_component(&l, &node, true, true).await;
    let (app, version) = define_app(&l, "taken").await;
    l.http_trigger(&app, true, true, "enable-http").await;
    l.release(&app, &version, "first").await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // The old execution's shim waits on the app's queue, on the edge.
    let waiting = {
        let edge = edge.clone();
        let app = app.clone();
        tokio::spawn(async move {
            edge.exchange
                .next(&app, "old-execution", std::time::Duration::from_secs(20))
                .await
                .is_none()
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // Another execution takes over, as the reconciler records it.
    let started = std::time::Instant::now();
    sqlx::query(
        "UPDATE app_http SET execution_id=(SELECT id FROM executions LIMIT 1) WHERE app_id=$1",
    )
    .bind(&app)
    .execute(&l.store.pool)
    .await
    .unwrap();
    assert!(waiting.await.unwrap(), "told to ask again, with nothing");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    listening.abort();
    l.finish().await;
}

/// The same for a request that takes the cold path, as one to an app that
/// is not serving does: it waits for its share with the lock let go,
/// rather than being refused because another edge holds the whole limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_request_waits_for_a_share_the_workspace_has_room_for() {
    let l = Lab::new().await;
    let edge = || {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
    };
    let (a, b) = (edge(), edge());
    let node = l.node("cold-wait-worker").await;
    let route = l.web_app("web", "apps.test").await;
    l.store.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    let host = s(&route["hostname"]).to_owned();
    let app: String = sqlx::query_scalar("SELECT app_id FROM app_http WHERE hostname=$1")
        .bind(&host)
        .fetch_one(&l.store.pool)
        .await
        .unwrap();
    let held = a.ingress_start(&host, 0).await.unwrap().1;
    a.flush_gateway().await.unwrap();
    b.flush_gateway().await.unwrap();
    // The second edge's gate for the app is closed: its request is cold.
    b.gateway.gates.close(&app);
    let flushing = {
        let a = a.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            a.flush_gateway().await.unwrap();
        })
    };
    let cold = b.load.snapshot()["gateway"]["cold"].as_u64().unwrap_or(0);
    let started = std::time::Instant::now();
    let request = b.ingress_start(&host, 0).await.unwrap().1;
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(
        b.load.snapshot()["gateway"]["cold"].as_u64().unwrap_or(0) > cold,
        "it went cold"
    );
    flushing.await.unwrap();
    b.ingress_finish(&request, Some(0)).await.unwrap();
    a.ingress_finish(&held, Some(0)).await.unwrap();
    l.finish().await;
}

/// Apps given to one edge while the other was away go back, the idle
/// ones, some at a time; and an edge that closes, as one restarting does,
/// keeps its apps for as long as a silent one would be believed.
#[tokio::test]
async fn idle_apps_go_back_to_an_edge_and_one_restarting_keeps_its_apps() {
    let l = Lab::new().await;
    let register = |name: &'static str, pin: char| {
        let (store, operator) = (l.store.clone(), l.operator.clone());
        async move {
            store
                .register_edge_keyed(
                    &operator,
                    json!({"name":name,"cert_sha256":pin.to_string().repeat(64),"endpoint":format!("https://{name}.internal:9444")}),
                    None,
                )
                .await
                .unwrap()
        }
    };
    let (first, second) = (register("edge-a", 'a').await, register("edge-b", 'b').await);
    let edge = |row: &Value| {
        Store::from_pool(l.store.pool.clone(), l.root.path())
            .unwrap()
            .serving(Serves::Edge)
            .as_edge(s(&row["id"]).to_owned())
    };
    let (a, b) = (edge(&first), edge(&second));
    for name in ["one", "two", "three", "four"] {
        l.web_app(name, "apps.test").await;
    }
    let owned = |edge: &Value| {
        let id = s(&edge["id"]).to_owned();
        let pool = l.store.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM app_edges WHERE edge_id=$1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    // Only the first is heard from: it is given every app.
    a.flush_gateway().await.unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!(owned(&first).await, 4);
    // The second comes. Apps that serve or start stay where they are;
    // idle ones go to it until the two are even.
    b.flush_gateway().await.unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!(owned(&second).await, 0, "none is idle yet");
    sqlx::query("UPDATE app_http SET state='idle',execution_id=NULL")
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!((owned(&first).await, owned(&second).await), (2, 2));
    // The second closes, as it does to restart: its apps stay its own.
    b.close_gateway().await.unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!(owned(&second).await, 2);
    // Silent past what a session is believed for, it is taken for gone.
    sqlx::query("UPDATE edges SET seen=now()-interval '16 seconds' WHERE id=$1")
        .bind(s(&second["id"]))
        .execute(&l.store.pool)
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    assert_eq!((owned(&first).await, owned(&second).await), (4, 0));
    l.finish().await;
}

/// A command run (`app_runs`) of a WebSocket-enabled app resolves `launch.owner`
/// to the edge owning that app, so `v1/run/ws` calls arriving on a non-owning
/// edge are forwarded to the owning edge where the client socket lives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_run_forwards_websocket_calls_to_owning_edge() {
    use fenders_control_plane::{forward::Forwarder, pki};
    use std::collections::BTreeMap;
    let l = Lab::new().await;
    let certs = tempfile::tempdir().unwrap();
    let pins = pki::create(
        certs.path(),
        &BTreeMap::from([
            ("owner".into(), vec!["127.0.0.1".into()]),
            ("passer".into(), vec!["127.0.0.1".into()]),
        ]),
    )
    .unwrap();
    let file = |name: &str| certs.path().join(name);
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = port.local_addr().unwrap();
    let owner_id = s(&l
        .store
        .register_edge_keyed(
            &l.operator,
            json!({
                "name": "ws-owner",
                "cert_sha256": s(&pins["owner"]),
                "endpoint": format!("https://127.0.0.1:{}", address.port())
            }),
            None,
        )
        .await
        .unwrap()["id"])
    .to_owned();
    let passer_id = s(&l
        .store
        .register_edge_keyed(
            &l.operator,
            json!({
                "name": "ws-passer",
                "cert_sha256": s(&pins["passer"]),
                "endpoint": "https://127.0.0.1:1"
            }),
            None,
        )
        .await
        .unwrap()["id"])
    .to_owned();
    let channel = || RunChannel::new("https://edges.test:9093", "fixture ca".into(), None).unwrap();
    let owner = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge)
        .as_edge(owner_id.clone())
        .with_forwarder(
            Forwarder::new(&file("ca.pem"), &file("owner.pem"), &file("owner.key")).unwrap(),
        )
        .with_run_channel(channel());
    let passer = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge)
        .as_edge(passer_id)
        .with_forwarder(
            Forwarder::new(&file("ca.pem"), &file("passer.pem"), &file("passer.key")).unwrap(),
        )
        .with_run_channel(channel());
    let state = |store: &Store| api::ApiState {
        store: store.clone(),
        domain: "apps.test".into(),
        tls: None,
    };
    let config = fenders_control_plane::transport::server_config(
        &file("owner.pem"),
        &file("owner.key"),
        Some(&file("ca.pem")),
    )
    .unwrap();
    let serving = tokio::spawn(fenders_control_plane::stream_listener::serve(
        port,
        config,
        fenders_control_plane::forward::router(state(&owner)),
        std::future::pending(),
    ));
    owner.flush_gateway().await.unwrap();
    let node = l.node("ws-cmd-worker").await;
    approve_component(&l, &node, true, true).await;
    let app = l
        .store
        .deploy_app(
            &l.operator,
            &l.tenant,
            &l.project,
            fenders_control_plane::apps::AppSubmission {
                value: json!({
                    "name": "ws-cmd-app",
                    "artifact_id": l.artifact,
                    "configuration": {"websocket": true},
                    "triggers": {"manual": true, "http": true}
                }),
                key: "create-ws-cmd-app",
                domain: "apps.test",
            },
        )
        .await
        .unwrap();
    let app_id = s(&app["resource_id"]).to_owned();
    l.store.schedule().await.unwrap();
    let http_execs = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &http_execs[0], "running", 1).await;
    l.store.schedule().await.unwrap();
    // Place an open WebSocket connection on `owner`.
    let _rx = owner
        .sockets
        .open("conn-cmd-1", &app_id, &l.tenant, &l.project)
        .unwrap();
    // Add a second worker so the manual command run has a free instance slot
    // alongside the serving HTTP execution.
    let cmd_node = l.node("ws-cmd-worker-2").await;
    // Trigger a manual command run of the app.
    let run = l
        .store
        .run_app(&l.operator, &l.tenant, &l.project, &app_id, "manual-ws-run")
        .await
        .unwrap();
    l.store.schedule().await.unwrap();
    let exec_id = s(&run["resource_id"]).to_owned();
    let exec_id: String = sqlx::query_scalar("SELECT execution_id FROM app_runs WHERE id=$1")
        .bind(&exec_id)
        .fetch_one(&l.store.pool)
        .await
        .unwrap();
    let generation: i64 = sqlx::query_scalar("SELECT generation FROM executions WHERE id=$1")
        .bind(&exec_id)
        .fetch_one(&l.store.pool)
        .await
        .unwrap();
    let bearer = s(&l
        .store
        .clone()
        .with_run_channel(channel())
        .assignment(s(&cmd_node["id"]), &exec_id, generation)
        .await
        .unwrap()["spec"]["channel"]["credential"])
    .to_owned();
    // Calling `GET v1/run/ws` on `passer` must forward to `owner` and return `conn-cmd-1`.
    let resp = run_channel::router(passer)
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/run/{exec_id}/{generation}/v1/run/ws"))
                .header("Authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["connections"], json!(["conn-cmd-1"]));
    serving.abort();
    l.finish().await;
}

/// In split mode (`Serves::Control`), idle teardown calls the owning edge's
/// authenticated mTLS `/_internal/close-gate/{app_id}` RPC: while the edge has
/// an active in-flight request the teardown is deferred, and once idle the edge
/// closes its gate and teardown proceeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_mode_idle_teardown_closes_owning_edge_gate_via_rpc() {
    use fenders_control_plane::{forward::Forwarder, pki};
    use std::collections::BTreeMap;
    let l = Lab::new().await;
    let certs = tempfile::tempdir().unwrap();
    let pins = pki::create(
        certs.path(),
        &BTreeMap::from([
            ("control".into(), vec!["127.0.0.1".into()]),
            ("edge-1".into(), vec!["127.0.0.1".into()]),
        ]),
    )
    .unwrap();
    let file = |name: &str| certs.path().join(name);
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = port.local_addr().unwrap();
    let edge_id = s(&l
        .store
        .register_edge_keyed(
            &l.operator,
            json!({
                "name": "rpc-edge-1",
                "cert_sha256": s(&pins["edge-1"]),
                "endpoint": format!("https://127.0.0.1:{}", address.port())
            }),
            None,
        )
        .await
        .unwrap()["id"])
    .to_owned();
    let channel = || RunChannel::new("https://edges.test:9093", "fixture ca".into(), None).unwrap();
    let control = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Control)
        .with_forwarder(
            Forwarder::new(&file("ca.pem"), &file("control.pem"), &file("control.key")).unwrap(),
        );
    let edge = Store::from_pool(l.store.pool.clone(), l.root.path())
        .unwrap()
        .serving(Serves::Edge)
        .as_edge(edge_id.clone())
        .with_forwarder(
            Forwarder::new(&file("ca.pem"), &file("edge-1.pem"), &file("edge-1.key")).unwrap(),
        )
        .with_run_channel(channel());
    let edge_state = api::ApiState {
        store: edge.clone(),
        domain: "apps.test".into(),
        tls: None,
    };
    let config = fenders_control_plane::transport::server_config(
        &file("edge-1.pem"),
        &file("edge-1.key"),
        Some(&file("ca.pem")),
    )
    .unwrap();
    let serving = tokio::spawn(fenders_control_plane::stream_listener::serve(
        port,
        config,
        fenders_control_plane::forward::router(edge_state.clone()),
        std::future::pending(),
    ));
    edge.flush_gateway().await.unwrap();
    let node = l.node("rpc-gate-worker").await;
    l.validated().await;
    let deployed = l
        .store
        .deploy_app(
            &l.operator,
            &l.tenant,
            &l.project,
            fenders_control_plane::apps::AppSubmission {
                value: json!({
                    "name": "web",
                    "artifact_id": l.artifact,
                    "configuration": {"keep_warm": false},
                    "triggers": {"manual": false, "http": true}
                }),
                key: "deploy-rpc-web",
                domain: "apps.test",
            },
        )
        .await
        .unwrap();
    let app_id = s(&deployed["resource_id"]).to_owned();
    let host = fenders_control_plane::app_http::hostname(&app_id, "apps.test").unwrap();
    control.schedule().await.unwrap();
    let all = l
        .store
        .resources(&l.operator, &l.tenant, &l.project, "executions", None)
        .await
        .unwrap();
    l.report(&node, &all[0], "running", 1).await;
    control.schedule().await.unwrap();
    assert_eq!(l.http(&app_id).await["state"], "serving");

    // Verify an unauthenticated call to `/_internal/close-gate/{app_id}` is rejected.
    let bad_req = Request::builder()
        .method("POST")
        .uri(format!("/_internal/close-gate/{app_id}"))
        .header(fenders_control_plane::forward::GATE_TOKEN, "forged-token")
        .body(Body::empty())
        .unwrap();
    let mut bad_req = bad_req;
    bad_req
        .extensions_mut()
        .insert(fenders_node_protocol::transport::PeerIdentity(Some(
            s(&pins["control"]).to_owned(),
        )));
    let bad_resp = fenders_control_plane::forward::router(edge_state)
        .oneshot(bad_req)
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // Admit an in-flight request on `edge` (not yet flushed to DB).
    let (_, req_id) = edge.ingress_start(&host, 0).await.unwrap();
    // Age `last_activity` in DB past 60s so control thinks it might be idle.
    sqlx::query("UPDATE app_http SET last_activity=now()-interval '120 seconds' WHERE app_id=$1")
        .bind(&app_id)
        .execute(&l.store.pool)
        .await
        .unwrap();
    // Control's schedule() asks `edge` to close the gate -> edge says busy (`closed: false`) -> stays serving!
    control.schedule().await.unwrap();
    assert_eq!(
        l.http(&app_id).await["state"],
        "serving",
        "in-flight request on owning edge must prevent split-mode idle teardown"
    );

    // Finish the request and flush so `edge` has nothing in flight or unflushed.
    edge.ingress_finish(&req_id, Some(10)).await.unwrap();
    edge.flush_gateway().await.unwrap();
    sqlx::query("UPDATE app_http SET last_activity=now()-interval '120 seconds' WHERE app_id=$1")
        .bind(&app_id)
        .execute(&l.store.pool)
        .await
        .unwrap();
    // Now control asks `edge` -> edge closes its gate (`closed: true`) -> app drains/stops!
    control.schedule().await.unwrap();
    assert!(
        matches!(
            l.http(&app_id).await["state"].as_str(),
            Some("stopping" | "idle")
        ),
        "idle app must tear down after owning edge closes gate: {}",
        l.http(&app_id).await
    );
    assert!(
        matches!(
            edge.gateway.gates.look(&host),
            fenders_control_plane::gate::Look::Closed
        ),
        "owning edge gate must be closed after RPC"
    );

    serving.abort();
    l.finish().await;
}
