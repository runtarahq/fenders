use super::*;
#[tokio::test]
async fn rejection_categories_are_durable_scoped_and_generation_fenced() {
    let l = Lab::new().await;
    let node = l.node("compiler").await;
    for (i, code) in [
        "invalid-component",
        "unsupported-imports",
        "incompatible-entry-points",
        "interface-limits",
        "component-not-accepted",
    ]
    .iter()
    .enumerate()
    {
        if i > 0 {
            let mut bytes = b"\0asm\x0d\0\x01\0".to_vec();
            bytes.push(i as u8);
            l.store
                .upload(&l.operator, &l.tenant, &l.project, &bytes)
                .await
                .unwrap();
        }
        let job = l
            .store
            .claim_component(s(&node["id"]), json!({"boot_id":"test-boot"}))
            .await
            .unwrap()["job"]
            .clone();
        let id = s(&job["artifact_id"]);
        let generation = n(&job["generation"]);
        assert!(l.store.component_result(s(&node["id"]),id,generation,json!({"boot_id":"test-boot","error":"<script>private compiler stderr</script>"})).await.is_err());
        let result = json!({"boot_id":"test-boot","error":code});
        assert!(
            l.store
                .component_result(s(&node["id"]), id, generation + 1, result.clone())
                .await
                .is_err()
        );
        l.store
            .component_result(s(&node["id"]), id, generation, result.clone())
            .await
            .unwrap();
        l.store
            .component_result(s(&node["id"]), id, generation, result)
            .await
            .unwrap();
        assert!(
            l.store
                .component_result(
                    s(&node["id"]),
                    id,
                    generation,
                    json!({"boot_id":"test-boot","error":"compiler-unavailable"})
                )
                .await
                .is_err()
        );
        l.store.migrate().await.unwrap();
        let (viewer, _) = l.credential("viewer", Some(&l.project)).await;
        let inspected = l
            .store
            .artifact_inspection(&viewer, &l.tenant, &l.project, id)
            .await
            .unwrap();
        assert_eq!(inspected["state"], "rejected");
        assert_eq!(inspected["error"], *code);
        assert!(inspected["inspection"].is_null());
        let other = l
            .store
            .create_project(
                &l.operator,
                &l.tenant,
                serde_json::from_value(json!({"name":format!("other-{i}")})).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            l.store
                .artifact_inspection(&l.operator, &l.tenant, s(&other["id"]), id)
                .await
                .unwrap_err()
                .status,
            StatusCode::NOT_FOUND
        );
        assert!(
            l.store
                .create_app(
                    &l.operator,
                    &l.tenant,
                    &l.project,
                    json!({"name":format!("bad-{i}"),"artifact_id":id}),
                    &format!("bad-{i}")
                )
                .await
                .is_err()
        );
    }
    l.finish().await;
}

#[tokio::test]
async fn transient_compiler_failures_stop_retrying_at_attempt_limit() {
    let l = Lab::start().await;
    l.heartbeat(&l.node, &l.boot, json!([])).await;
    let uploaded = l
        .store
        .upload_artifact(
            &l.owner,
            &l.tenant,
            &l.project,
            b"\0asm\x0d\0\x01\0bomb",
            "bomb-key",
        )
        .await
        .unwrap();
    let artifact = s(&uploaded["id"]).to_owned();
    for attempt in 1..=fenders_control_plane::artifacts::MAX_VALIDATION_ATTEMPTS {
        let claimed = l
            .store
            .claim_component(&l.node, json!({"boot_id": l.boot}))
            .await
            .unwrap();
        assert_eq!(claimed["job"]["artifact_id"], artifact, "attempt {attempt}");
        let generation = claimed["job"]["generation"].as_i64().unwrap();
        l.store
            .component_result(
                &l.node,
                &artifact,
                generation,
                json!({"boot_id": l.boot, "error": "compiler-unavailable"}),
            )
            .await
            .unwrap();
        sqlx::query("UPDATE artifact_validations SET available_at=now()-interval '1 second' WHERE artifact_id=$1")
            .bind(&artifact)
            .execute(&l.pool)
            .await
            .unwrap();
    }
    let inspection = l
        .store
        .artifact_inspection(&l.owner, &l.tenant, &l.project, &artifact)
        .await
        .unwrap();
    assert_eq!(inspection["state"], "rejected");
    assert_eq!(inspection["error"], "component-not-accepted");
    let next = l
        .store
        .claim_component(&l.node, json!({"boot_id": l.boot}))
        .await
        .unwrap();
    assert!(next["job"].is_null());
    l.finish().await;
}
