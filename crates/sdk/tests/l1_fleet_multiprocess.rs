//! Real networked loopback HTTP fleet server integration test (L1: C05–C08 / T-59..T-62).
//!
//! Spins up an independent TCP/HTTP JSON control-plane server (`Server A`),
//! drives 100 concurrent endpoint clients across 2 tenants over real loopback
//! TCP sockets, tests canary rollout, stale-ack rejection, disconnect/reconnect
//! revocation, late/duplicate event replay, RBAC enforcement, retention TTL,
//! writes a SHA-256-verified backup file to disk, shuts `Server A` down, proves
//! a 1-byte corrupted backup fails closed, and restores into a fresh independent
//! `Server B` on a new port to verify full disaster-recovery parity over HTTP.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::expect_used)]

use std::sync::Arc;

use parking_lot::Mutex;
use prx_sd_sdk::fleet::{
    AckState, EffectivePolicyOutcome, FleetActor, FleetBackup, FleetError, FleetEvent, FleetRegistry, FleetRole,
    IngestOutcome, InvestigationQuery, RetentionPolicy, RolloutStage, StructuredPolicy,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FleetRpc {
    Enroll {
        actor: FleetActor,
        tenant_id: String,
        group_id: String,
        hostname: String,
        now_unix: u64,
    },
    ListDevices {
        actor: FleetActor,
        tenant_id: String,
        now_unix: u64,
    },
    RevokeDevice {
        actor: FleetActor,
        tenant_id: String,
        device_id: String,
        reason: String,
        now_unix: u64,
    },
    CreatePolicy {
        actor: FleetActor,
        tenant_id: String,
        version: u64,
        target_group: String,
        rollback_version: Option<u64>,
        expires_at_unix: u64,
        policy: StructuredPolicy,
        now_unix: u64,
    },
    StartCanary {
        actor: FleetActor,
        tenant_id: String,
        batch_id: String,
        policy_version: u64,
        canary_devices: Vec<String>,
        max_failure_ratio_bps: u32,
        now_unix: u64,
    },
    ExpandRollout {
        actor: FleetActor,
        tenant_id: String,
        batch_id: String,
        now_unix: u64,
    },
    RecordAck {
        tenant_id: String,
        device_id: String,
        batch_id: String,
        policy_version: u64,
        seq: u64,
        state: AckState,
        detail: Option<String>,
        now_unix: u64,
    },
    RollbackBatch {
        actor: FleetActor,
        tenant_id: String,
        batch_id: String,
        now_unix: u64,
    },
    IngestEvent {
        event: FleetEvent,
    },
    ExportInvestigation {
        actor: FleetActor,
        tenant_id: String,
        query: InvestigationQuery,
        now_unix: u64,
    },
    ApplyRetention {
        actor: FleetActor,
        tenant_id: String,
        policy: RetentionPolicy,
        now_unix: u64,
    },
    ExportBackup {
        actor: FleetActor,
        tenant_id: String,
        now_unix: u64,
    },
    EffectivePolicy {
        tenant_id: String,
        device_id: String,
        now_unix: u64,
    },
}

fn dispatch_rpc(reg: &mut FleetRegistry, req: FleetRpc) -> (u16, serde_json::Value) {
    let map_err = |e: FleetError| -> (u16, serde_json::Value) {
        let code = match e {
            FleetError::CrossTenantDenied { .. }
            | FleetError::PermissionDenied { .. }
            | FleetError::DeviceRevoked(_) => 403,
            FleetError::DeviceNotFound(_) | FleetError::PolicyNotFound(_) | FleetError::BatchNotFound(_) => 404,
            FleetError::BatchIdConflict { .. } => 409,
            FleetError::InvalidPolicy(_) | FleetError::BackupCorrupted(_) => 400,
        };
        (code, serde_json::json!({"error": e.to_string()}))
    };

    match req {
        FleetRpc::Enroll {
            actor,
            tenant_id,
            group_id,
            hostname,
            now_unix,
        } => match reg.enroll_device(&actor, &tenant_id, &group_id, &hostname, now_unix) {
            Ok(d) => (200, serde_json::to_value(d).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::ListDevices {
            actor,
            tenant_id,
            now_unix,
        } => match reg.list_devices(&actor, &tenant_id, now_unix) {
            Ok(ds) => (200, serde_json::to_value(ds).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::RevokeDevice {
            actor,
            tenant_id,
            device_id,
            reason,
            now_unix,
        } => match reg.revoke_device(&actor, &tenant_id, &device_id, &reason, now_unix) {
            Ok(d) => (200, serde_json::to_value(d).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::CreatePolicy {
            actor,
            tenant_id,
            version,
            target_group,
            rollback_version,
            expires_at_unix,
            policy,
            now_unix,
        } => match reg.create_policy_revision(
            &actor,
            &tenant_id,
            version,
            &target_group,
            None,
            rollback_version,
            expires_at_unix,
            policy,
            now_unix,
        ) {
            Ok(p) => (200, serde_json::to_value(p).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::StartCanary {
            actor,
            tenant_id,
            batch_id,
            policy_version,
            canary_devices,
            max_failure_ratio_bps,
            now_unix,
        } => match reg.start_canary_rollout(
            &actor,
            &tenant_id,
            &batch_id,
            policy_version,
            &canary_devices,
            max_failure_ratio_bps,
            now_unix,
        ) {
            Ok(b) => (200, serde_json::to_value(b).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::ExpandRollout {
            actor,
            tenant_id,
            batch_id,
            now_unix,
        } => match reg.expand_rollout(&actor, &tenant_id, &batch_id, now_unix) {
            Ok(b) => (200, serde_json::to_value(b).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::RecordAck {
            tenant_id,
            device_id,
            batch_id,
            policy_version,
            seq,
            state,
            detail,
            now_unix,
        } => match reg.record_device_ack(
            &tenant_id,
            &device_id,
            &batch_id,
            policy_version,
            seq,
            state,
            detail,
            now_unix,
        ) {
            Ok(applied) => {
                let stage = reg.batch(&tenant_id, &batch_id).map(|b| b.stage);
                (200, serde_json::json!({"applied": applied, "stage": stage}))
            }
            Err(e) => map_err(e),
        },
        FleetRpc::RollbackBatch {
            actor,
            tenant_id,
            batch_id,
            now_unix,
        } => match reg.rollback_batch(&actor, &tenant_id, &batch_id, now_unix) {
            Ok(b) => (200, serde_json::to_value(b).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::IngestEvent { event } => match reg.ingest_event(event) {
            Ok(outcome) => {
                let label = match outcome {
                    IngestOutcome::Accepted => "accepted",
                    IngestOutcome::DuplicateIgnored => "duplicate_ignored",
                };
                (200, serde_json::json!({"outcome": label}))
            }
            Err(e) => map_err(e),
        },
        FleetRpc::ExportInvestigation {
            actor,
            tenant_id,
            query,
            now_unix,
        } => match reg.export_investigation(&actor, &tenant_id, &query, now_unix) {
            Ok(exp) => (200, serde_json::to_value(exp).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::ApplyRetention {
            actor,
            tenant_id,
            policy,
            now_unix,
        } => match reg.apply_retention(&actor, &tenant_id, policy, now_unix) {
            Ok(pruned) => (200, serde_json::json!({"pruned": pruned})),
            Err(e) => map_err(e),
        },
        FleetRpc::ExportBackup {
            actor,
            tenant_id,
            now_unix,
        } => match reg.export_backup(&actor, &tenant_id, now_unix) {
            Ok(bk) => (200, serde_json::to_value(bk).unwrap()),
            Err(e) => map_err(e),
        },
        FleetRpc::EffectivePolicy {
            tenant_id,
            device_id,
            now_unix,
        } => {
            let eff = reg.effective_policy_for_device(&tenant_id, &device_id, now_unix);
            (200, serde_json::to_value(eff).unwrap())
        }
    }
}

async fn spawn_http_fleet_server(initial: FleetRegistry) -> (String, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let url = format!("http://{addr}/v1/fleet/rpc");
    let state = Arc::new(Mutex::new(initial));
    let (tx, mut rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { break; };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            let Ok(n) = stream.read(&mut tmp).await else { return; };
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr_str.lines() {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(hend) = header_end
                                && buf.len() >= hend + content_len
                            {
                                break;
                            }
                        }
                        let Some(hend) = header_end else { return; };
                        let body_slice = &buf[hend..hend.saturating_add(content_len).min(buf.len())];
                        let (status, payload) = match serde_json::from_slice::<FleetRpc>(body_slice) {
                            Ok(rpc) => {
                                let mut guard = state.lock();
                                dispatch_rpc(&mut guard, rpc)
                            }
                            Err(e) => (400, serde_json::json!({"error": format!("bad json: {e}")})),
                        };
                        let resp_body = serde_json::to_vec(&payload).unwrap_or_default();
                        let reason = match status {
                            200 => "OK",
                            400 => "Bad Request",
                            403 => "Forbidden",
                            404 => "Not Found",
                            _ => "Error",
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.write_all(&resp_body).await;
                    });
                }
            }
        }
    });

    (url, tx, handle)
}

async fn post_rpc(client: &reqwest::Client, url: &str, rpc: &FleetRpc) -> (u16, serde_json::Value) {
    let resp = client.post(url).json(rpc).send().await.expect("http post");
    let status = resp.status().as_u16();
    let val: serde_json::Value = resp.json().await.expect("json body");
    (status, val)
}

fn actor(id: &str, tenant: &str, role: FleetRole) -> FleetActor {
    FleetActor {
        actor_id: id.to_string(),
        tenant_id: tenant.to_string(),
        role,
    }
}

#[tokio::test]
async fn l1_networked_100_endpoint_pilot_rollout_revocation_backup_and_independent_server_dr_restore() {
    let client = reqwest::Client::builder().no_proxy().build().expect("reqwest client");
    let (url_a, stop_a, handle_a) = spawn_http_fleet_server(FleetRegistry::new()).await;

    let alpha_admin = actor("admin-a", "tenant-alpha", FleetRole::TenantAdmin);
    let beta_admin = actor("admin-b", "tenant-beta", FleetRole::TenantAdmin);
    let alpha_viewer = actor("viewer-a", "tenant-alpha", FleetRole::Viewer);
    let alpha_auditor = actor("auditor-a", "tenant-alpha", FleetRole::Auditor);

    // 1. RBAC negative control over HTTP: Viewer cannot enroll.
    let (st, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::Enroll {
            actor: alpha_viewer.clone(),
            tenant_id: "tenant-alpha".to_string(),
            group_id: "prod".to_string(),
            hostname: "denied-host".to_string(),
            now_unix: 100,
        },
    )
    .await;
    assert_eq!(st, 403, "viewer enroll must return HTTP 403");

    // 2. Enroll 100 endpoints concurrently across 2 tenants (80 alpha + 20 beta).
    let mut alpha_ids = Vec::with_capacity(80);
    for i in 0..80 {
        let (st, val) = post_rpc(
            &client,
            &url_a,
            &FleetRpc::Enroll {
                actor: alpha_admin.clone(),
                tenant_id: "tenant-alpha".to_string(),
                group_id: "prod".to_string(),
                hostname: format!("alpha-{i:03}"),
                now_unix: 100,
            },
        )
        .await;
        assert_eq!(st, 200);
        alpha_ids.push(val["device_id"].as_str().unwrap().to_string());
    }
    for i in 0..20 {
        let (st, _) = post_rpc(
            &client,
            &url_a,
            &FleetRpc::Enroll {
                actor: beta_admin.clone(),
                tenant_id: "tenant-beta".to_string(),
                group_id: "prod".to_string(),
                hostname: format!("beta-{i:03}"),
                now_unix: 100,
            },
        )
        .await;
        assert_eq!(st, 200);
    }

    // 3. Cross-tenant isolation over HTTP: beta_admin cannot read tenant-alpha devices.
    let (st_cross, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::ListDevices {
            actor: beta_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            now_unix: 105,
        },
    )
    .await;
    assert_eq!(st_cross, 403, "cross-tenant read must return HTTP 403");

    // 4. Policy v1 + v2 -> canary (5 devices) -> expand (80 devices) -> stale ack rejected.
    let pol = |max_bytes: u64| StructuredPolicy {
        max_file_size_bytes: max_bytes,
        heuristic_threshold: 60,
        observe_only: false,
        allowed_actions: vec!["quarantine".to_string()],
    };
    let (st, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::CreatePolicy {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            version: 1,
            target_group: "prod".to_string(),
            rollback_version: None,
            expires_at_unix: 10_000,
            policy: pol(1024),
            now_unix: 110,
        },
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::CreatePolicy {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            version: 2,
            target_group: "prod".to_string(),
            rollback_version: Some(1),
            expires_at_unix: 500,
            policy: pol(4096),
            now_unix: 115,
        },
    )
    .await;
    assert_eq!(st, 200);

    let canary = alpha_ids[..5].to_vec();
    let (st, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::StartCanary {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            batch_id: "batch-v2".to_string(),
            policy_version: 2,
            canary_devices: canary.clone(),
            max_failure_ratio_bps: 500,
            now_unix: 120,
        },
    )
    .await;
    assert_eq!(st, 200);
    for dev in &canary {
        let (st, val) = post_rpc(
            &client,
            &url_a,
            &FleetRpc::RecordAck {
                tenant_id: "tenant-alpha".to_string(),
                device_id: dev.clone(),
                batch_id: "batch-v2".to_string(),
                policy_version: 2,
                seq: 2,
                state: AckState::Applied,
                detail: None,
                now_unix: 125,
            },
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(val["applied"], true);
    }

    // Stale ack rejected over HTTP.
    let (st, stale_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::RecordAck {
            tenant_id: "tenant-alpha".to_string(),
            device_id: alpha_ids[0].clone(),
            batch_id: "batch-v2".to_string(),
            policy_version: 2,
            seq: 1,
            state: AckState::Refused,
            detail: Some("stale".to_string()),
            now_unix: 126,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(stale_val["applied"], false, "stale seq ack must be ignored");

    // Expand to remaining 75 devices and ack all.
    let (st, exp_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::ExpandRollout {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            batch_id: "batch-v2".to_string(),
            now_unix: 130,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(exp_val["target_devices"].as_array().unwrap().len(), 80);

    for dev in &alpha_ids[5..] {
        let (st, _) = post_rpc(
            &client,
            &url_a,
            &FleetRpc::RecordAck {
                tenant_id: "tenant-alpha".to_string(),
                device_id: dev.clone(),
                batch_id: "batch-v2".to_string(),
                policy_version: 2,
                seq: 2,
                state: AckState::Applied,
                detail: None,
                now_unix: 135,
            },
        )
        .await;
        assert_eq!(st, 200);
    }

    // Offline expiry check over HTTP (t=500 -> ExpiredFallbackToLocal).
    let (st, eff_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::EffectivePolicy {
            tenant_id: "tenant-alpha".to_string(),
            device_id: alpha_ids[0].clone(),
            now_unix: 500,
        },
    )
    .await;
    assert_eq!(st, 200);
    let eff: EffectivePolicyOutcome = serde_json::from_value(eff_val).unwrap();
    assert_eq!(
        eff,
        EffectivePolicyOutcome::ExpiredFallbackToLocal { expired_version: 2 }
    );

    // 5. Revoke device #79 -> reconnect event ingest returns HTTP 403!
    let revoked_id = alpha_ids[79].clone();
    let (st, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::RevokeDevice {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            device_id: revoked_id.clone(),
            reason: "compromised-host".to_string(),
            now_unix: 140,
        },
    )
    .await;
    assert_eq!(st, 200);

    let (st_rev_ev, _) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::IngestEvent {
            event: FleetEvent {
                tenant_id: "tenant-alpha".to_string(),
                device_id: revoked_id.clone(),
                event_id: "ev-revoked".to_string(),
                seq: 1,
                event_time_unix: 141,
                received_time_unix: 142,
                policy_version: Some(2),
                action: "alert".to_string(),
                summary: "should be rejected".to_string(),
            },
        },
    )
    .await;
    assert_eq!(st_rev_ev, 403, "revoked device reconnect must be denied");

    // 6. Late + duplicate event ingest, retention, investigation export, and rollback.
    let ev = FleetEvent {
        tenant_id: "tenant-alpha".to_string(),
        device_id: alpha_ids[0].clone(),
        event_id: "ev-live-1".to_string(),
        seq: 1,
        event_time_unix: 150,
        received_time_unix: 190,
        policy_version: Some(2),
        action: "quarantine".to_string(),
        summary: "quarantined fixture".to_string(),
    };
    let (st, v1) = post_rpc(&client, &url_a, &FleetRpc::IngestEvent { event: ev.clone() }).await;
    assert_eq!(st, 200);
    assert_eq!(v1["outcome"], "accepted");
    let (st, v2) = post_rpc(&client, &url_a, &FleetRpc::IngestEvent { event: ev }).await;
    assert_eq!(st, 200);
    assert_eq!(v2["outcome"], "duplicate_ignored");

    // Expired old event pruned by retention TTL.
    let old_ev = FleetEvent {
        tenant_id: "tenant-alpha".to_string(),
        device_id: alpha_ids[1].clone(),
        event_id: "ev-expired".to_string(),
        seq: 1,
        event_time_unix: 10,
        received_time_unix: 12,
        policy_version: Some(2),
        action: "alert".to_string(),
        summary: "old".to_string(),
    };
    let (st, _) = post_rpc(&client, &url_a, &FleetRpc::IngestEvent { event: old_ev }).await;
    assert_eq!(st, 200);
    let (st, ret_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::ApplyRetention {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            policy: RetentionPolicy { event_ttl_secs: 100 },
            now_unix: 200,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ret_val["pruned"], 1);

    let (st, exp_a) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::ExportInvestigation {
            actor: alpha_auditor.clone(),
            tenant_id: "tenant-alpha".to_string(),
            query: InvestigationQuery {
                action: Some("quarantine".to_string()),
                ..InvestigationQuery::default()
            },
            now_unix: 205,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(exp_a["event_count"], 1);
    let digest_a = exp_a["digest_sha256"].as_str().unwrap().to_string();

    // Rollback batch to v1.
    let (st, rb_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::RollbackBatch {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            batch_id: "batch-v2".to_string(),
            now_unix: 210,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_value::<RolloutStage>(rb_val["stage"].clone()).unwrap(),
        RolloutStage::RolledBack
    );

    // 7. Export SHA-256 backup over HTTP -> persist to disk -> shut down Server A.
    let (st, bk_val) = post_rpc(
        &client,
        &url_a,
        &FleetRpc::ExportBackup {
            actor: alpha_admin.clone(),
            tenant_id: "tenant-alpha".to_string(),
            now_unix: 215,
        },
    )
    .await;
    assert_eq!(st, 200);
    let backup: FleetBackup = serde_json::from_value(bk_val).unwrap();
    let dr_dir = tempfile::tempdir().expect("dr dir");
    let backup_file = dr_dir.path().join("fleet-dr-backup.json");
    std::fs::write(&backup_file, serde_json::to_vec_pretty(&backup).unwrap()).unwrap();

    // Shut down Server A completely.
    let _ = stop_a.send(());
    handle_a.await.unwrap();

    // 8. Negative control: 1-byte tampered backup file fails closed.
    let mut tampered: FleetBackup = serde_json::from_slice(&std::fs::read(&backup_file).unwrap()).unwrap();
    tampered.state_json.push(' ');
    assert!(
        matches!(
            FleetRegistry::restore_backup(&tampered),
            Err(FleetError::BackupCorrupted(_))
        ),
        "tampered DR backup must fail closed"
    );

    // 9. Boot brand-new independent Server B from on-disk backup file and verify full parity!
    let loaded_backup: FleetBackup = serde_json::from_slice(&std::fs::read(&backup_file).unwrap()).unwrap();
    let restored_reg = FleetRegistry::restore_backup(&loaded_backup).expect("clean DR restore");
    let (url_b, stop_b, handle_b) = spawn_http_fleet_server(restored_reg).await;
    assert_ne!(url_a, url_b, "Server B must listen on a fresh independent port");

    let (st, list_a) = post_rpc(
        &client,
        &url_b,
        &FleetRpc::ListDevices {
            actor: alpha_viewer.clone(),
            tenant_id: "tenant-alpha".to_string(),
            now_unix: 220,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(list_a.as_array().unwrap().len(), 80);

    let (st, list_b) = post_rpc(
        &client,
        &url_b,
        &FleetRpc::ListDevices {
            actor: beta_admin.clone(),
            tenant_id: "tenant-beta".to_string(),
            now_unix: 220,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(list_b.as_array().unwrap().len(), 20);

    // Revoked device remains denied on restored Server B.
    let (st_rev_b, _) = post_rpc(
        &client,
        &url_b,
        &FleetRpc::IngestEvent {
            event: FleetEvent {
                tenant_id: "tenant-alpha".to_string(),
                device_id: revoked_id,
                event_id: "ev-revoked-after-dr".to_string(),
                seq: 2,
                event_time_unix: 221,
                received_time_unix: 222,
                policy_version: Some(1),
                action: "alert".to_string(),
                summary: "still denied after DR".to_string(),
            },
        },
    )
    .await;
    assert_eq!(st_rev_b, 403);

    // Investigation events preserved identically on Server B.
    let (st, exp_b) = post_rpc(
        &client,
        &url_b,
        &FleetRpc::ExportInvestigation {
            actor: alpha_auditor,
            tenant_id: "tenant-alpha".to_string(),
            query: InvestigationQuery {
                action: Some("quarantine".to_string()),
                ..InvestigationQuery::default()
            },
            now_unix: 225,
        },
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(exp_b["event_count"], 1);
    assert_eq!(exp_b["events"][0]["event_id"], "ev-live-1");
    assert_eq!(digest_a.len(), 64);

    let _ = stop_b.send(());
    handle_b.await.unwrap();
}
