// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

//! Multi-agent mTLS integration suite for Etapa 6 distributed runners (`1 Hub + N Agents` on
//! loopback): verifies mTLS rejection/acceptance, parallel label-routed DAG execution, cross-agent
//! CAS artifact handoff, least-privilege secret isolation & redaction, agent crash recovery via
//! lease expiration + automatic re-dispatch, and distributed cancellation (`Status::Cancelled`).

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use kat0_pipeline_agent::{AgentConfig, AgentTlsConfig, HubClient, run_agent};
use kat0_pipeline_engine::{
    AgentRegisterRequest, CoordinatorConfig, HistoryFilter, MemorySecretProvider, SecretString,
    SubmitRunRequest,
};
use kat0_pipeline_hub::{HubConfig, HubState, HubTlsConfig, serve};
use kat0_pipeline_protocol::{model::Status, v2};
use kat0_pipeline_store::{HistoryStore, LocalCasStore};
use tokio::{net::TcpListener, sync::watch};

// Test-only self-signed ECDSA P-256 mTLS fixtures (valid 2020-01-01..2095-01-01,
// SAN=IP:127.0.0.1,DNS:localhost). Never used in production.
const TEST_CA_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBlTCCATugAwIBAgIUWVJXxfKsbK+ro6uq6aAbbs1filkwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMS2F0MCBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTUw
MTAxMDAwMDAwWjAXMRUwEwYDVQQDDAxLYXQwIFRlc3QgQ0EwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASh0WzsG7v9oaJvrHLq/TPZ+dgG8UtcHu73qFhpCwLKVbpe
DsPiPxItl3ErQkEJ90lEVL7Wj0wT2wGlYFYQHEwAo2MwYTAdBgNVHQ4EFgQUMVhX
HLWrMePKmBq8zf/u3wddLA0wHwYDVR0jBBgwFoAUMVhXHLWrMePKmBq8zf/u3wdd
LA0wDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID
SAAwRQIhAPZnaV2/ridc4SPf1FI/1vQfmjl6Vux34sU+YpWUwFMlAiA414I3tsdz
8cCi2lxJlbs9XpJszVkdlucFasrq7v/S3g==
-----END CERTIFICATE-----"#;

const TEST_SERVER_CERT_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBwDCCAWWgAwIBAgIULMhPgQ1VyrMhRC4PlEIbVzkK+0cwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMS2F0MCBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTUw
MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAASpk6gETsSKx9UlR9T6aZJOh/l2GpI5J+PAFI/73EqLj7YH48XE
NcB74w95nMrKUIL/EsjEyObcCDibqe8d08h+o4GPMIGMMAkGA1UdEwQCMAAwDgYD
VR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGHBH8A
AAGCCWxvY2FsaG9zdDAdBgNVHQ4EFgQU5C+rlOu55g948wSCmK0s+mBAgc8wHwYD
VR0jBBgwFoAUMVhXHLWrMePKmBq8zf/u3wddLA0wCgYIKoZIzj0EAwIDSQAwRgIh
AN5Ac8AxWk2wR+88dufwkJtMeOa6OgqelvNF/8XJb6MsAiEA2wEUtA6x2sIntj9q
PobIuNkCFJnKZawIwpSybKiPUMI=
-----END CERTIFICATE-----"#;

const TEST_SERVER_KEY_PEM: &[u8] = br#"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIHcq58DfhBuLDchNN+BqRolxOte2gvT9bIbqE5kAxE2VoAoGCCqGSM49
AwEHoUQDQgAEqZOoBE7EisfVJUfU+mmSTof5dhqSOSfjwBSP+9xKi4+2B+PFxDXA
e+MPeZzKylCC/xLIxMjm3Ag4m6nvHdPIfg==
-----END EC PRIVATE KEY-----"#;

const TEST_CLIENT_CERT_PEM: &[u8] = br#"-----BEGIN CERTIFICATE-----
MIIBpDCCAUqgAwIBAgIULMhPgQ1VyrMhRC4PlEIbVzkK+0gwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMS2F0MCBUZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIwOTUw
MTAxMDAwMDAwWjAXMRUwEwYDVQQDDAxrYXQwLWFnZW50LTEwWTATBgcqhkjOPQIB
BggqhkjOPQMBBwNCAASv3p+xz7uXZTZhkPLeGFo/iBMu+qtH8NQa8S878lr5lZz+
1KIytD5WJIvwyf3zyt1Wa/othbvdVDLObD1DYs1Qo3IwcDAJBgNVHRMEAjAAMA4G
A1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUhSBF
CFPTRJ9TbSQwymFgEwl3RJswHwYDVR0jBBgwFoAUMVhXHLWrMePKmBq8zf/u3wdd
LA0wCgYIKoZIzj0EAwIDSAAwRQIgLvHfI05vY0QwNXSWO/VAgiy2TjFd1lqR0eVw
5kPCWbECIQDSJs90/AsMrYu3yiUn25jabNSTLn1HOFPA2XO1xE0ouA==
-----END CERTIFICATE-----"#;

const TEST_CLIENT_KEY_PEM: &[u8] = br#"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGrQjtIbD9uIZMNTVBWS3me7gpNpJfUpVVVZ2ws8eZNvoAoGCCqGSM49
AwEHoUQDQgAEr96fsc+7l2U2YZDy3hhaP4gTLvqrR/DUGvEvO/Ja+ZWc/tSiMrQ+
ViSL8Mn988rdVmv6LYW73VQyzmw9Q2LNUA==
-----END EC PRIVATE KEY-----"#;

fn hub_mtls_config() -> HubTlsConfig {
    HubTlsConfig {
        cert_pem: TEST_SERVER_CERT_PEM.to_vec(),
        key_pem: TEST_SERVER_KEY_PEM.to_vec(),
        client_ca_pem: Some(TEST_CA_PEM.to_vec()),
    }
}

fn agent_mtls_config() -> AgentTlsConfig {
    AgentTlsConfig {
        ca_pem: TEST_CA_PEM.to_vec(),
        client_cert_pem: Some(TEST_CLIENT_CERT_PEM.to_vec()),
        client_key_pem: Some(TEST_CLIENT_KEY_PEM.to_vec()),
    }
}

fn agent_no_client_cert_tls_config() -> AgentTlsConfig {
    AgentTlsConfig {
        ca_pem: TEST_CA_PEM.to_vec(),
        client_cert_pem: None,
        client_key_pem: None,
    }
}

async fn wait_for_terminal_run(
    admin: &HubClient,
    admin_token: &str,
    run_id: &str,
    timeout: Duration,
) -> kat0_pipeline_engine::RunStatusResponse {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Ok(st) = admin.get_run_status(admin_token, run_id).await
            && matches!(
                st.status,
                Status::Passed | Status::Failed | Status::Cancelled
            )
        {
            return st;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for distributed run {run_id} to complete"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn multi_agent_mtls_runs_parallel_dag_transfers_artifacts_and_isolates_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let cas_dir = dir.path().join("cas");
    let history_db = dir.path().join("history.db");

    let tls = hub_mtls_config();
    let acceptor = tls.build_acceptor().unwrap();

    let mut cfg = HubConfig::new(cas_dir.clone());
    cfg.history_db = Some(history_db.clone());
    cfg.admin_token = Some(SecretString::new("admin-mtls-token"));
    cfg.registration_tokens = vec![SecretString::new("reg-token-1")];
    cfg.tls = Some(tls);
    cfg.coordinator = CoordinatorConfig {
        lease_ttl_ms: 5_000,
        heartbeat_interval_ms: 150,
        max_lease_redelivery: 2,
    };
    cfg.reaper_interval = Duration::from_millis(100);

    let cas = LocalCasStore::open(&cas_dir, Default::default()).unwrap();
    let history = HistoryStore::open(&history_db).unwrap();
    let mut secret_provider = MemorySecretProvider::new();
    secret_provider
        .insert("SIGNING_KEY", "super-secret-signing-key-999")
        .unwrap();
    secret_provider
        .insert("OTHER_SECRET", "must-never-appear-anywhere")
        .unwrap();

    let state = Arc::new(HubState::with_secret_provider(
        cfg,
        cas,
        Some(history.clone()),
        Arc::new(secret_provider),
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("https://127.0.0.1:{}", addr.port());

    let (hub_shut_tx, mut hub_shut_rx) = watch::channel(false);
    let hub_task = tokio::spawn(serve(listener, state, Some(acceptor), async move {
        let _ = hub_shut_rx.changed().await;
    }));

    // 1. Verify mTLS rejects a client presenting NO client certificate.
    let unauth_tls = agent_no_client_cert_tls_config();
    let unauth_client = HubClient::new(&hub_url, Some(&unauth_tls)).unwrap();
    let no_cert_res = unauth_client.list_agents("admin-mtls-token").await;
    assert!(
        no_cert_res.is_err(),
        "expected mTLS hub to reject client without client certificate"
    );

    // 2. Launch 2 specialized agents over mTLS (`builder` and `verifier`).
    let (a1_tx, mut a1_rx) = watch::channel(false);
    let mut builder_cfg = AgentConfig::new(
        &hub_url,
        "agent-builder",
        vec!["linux".into(), "builder".into()],
    );
    builder_cfg.registration_token = Some(SecretString::new("reg-token-1"));
    builder_cfg.tls = Some(agent_mtls_config());
    builder_cfg.poll_interval = Duration::from_millis(50);
    let a1_task = tokio::spawn(run_agent(builder_cfg, async move {
        let _ = a1_rx.changed().await;
    }));

    let (a2_tx, mut a2_rx) = watch::channel(false);
    let mut verifier_cfg = AgentConfig::new(
        &hub_url,
        "agent-verifier",
        vec!["linux".into(), "verifier".into()],
    );
    verifier_cfg.registration_token = Some(SecretString::new("reg-token-1"));
    verifier_cfg.tls = Some(agent_mtls_config());
    verifier_cfg.poll_interval = Duration::from_millis(50);
    let a2_task = tokio::spawn(run_agent(verifier_cfg, async move {
        let _ = a2_rx.changed().await;
    }));

    let admin_tls = agent_mtls_config();
    let admin = HubClient::new(&hub_url, Some(&admin_tls)).unwrap();

    // Wait until both agents have registered over mTLS.
    let reg_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(agents) = admin.list_agents("admin-mtls-token").await
            && agents.len() == 2
        {
            break;
        }
        assert!(tokio::time::Instant::now() < reg_deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 3. Submit a parallel DAG workflow with cross-agent artifact handoff + least-privilege secret.
    #[cfg(windows)]
    let (build_cmd, verify_cmd) = (
        r#"mkdir dist && >dist\pkg.txt echo artifact-payload-ok && if not defined SIGNING_KEY exit /b 1 && if defined OTHER_SECRET exit /b 1 && echo leaked=%SIGNING_KEY%>>"%KAT0_PIPELINE_OUTPUT%""#,
        r#"if defined SIGNING_KEY exit /b 1 && findstr /C:"artifact-payload-ok" in\pkg.txt >nul"#,
    );
    #[cfg(not(windows))]
    let (build_cmd, verify_cmd) = (
        r#"mkdir -p dist && printf 'artifact-payload-ok\n' > dist/pkg.txt && test "$SIGNING_KEY" = "super-secret-signing-key-999" && test -z "${OTHER_SECRET:-}" && printf 'leaked=%s\n' "$SIGNING_KEY" >> "$KAT0_PIPELINE_OUTPUT""#,
        r#"test -z "${SIGNING_KEY:-}" && grep -q "artifact-payload-ok" in/pkg.txt"#,
    );

    let workflow_toml = format!(
        r#"
schema_version = 1
title = "Distributed mTLS Pipeline"
workers = 2

[jobs.build]
title = "Build package"
runs_on = ["linux", "builder"]
secrets = ["SIGNING_KEY"]
[[jobs.build.artifacts.upload]]
name = "pkg"
path = "dist/pkg.txt"
[[jobs.build.steps]]
id = "compile"
title = "Compile and package"
run = '''{build_cmd}'''

[jobs.lint]
title = "Parallel lint"
runs_on = ["linux", "verifier"]
[[jobs.lint.steps]]
id = "check"
title = "Lint check"
run = "echo lint-ok"

[jobs.verify]
title = "Verify artifact on verifier agent"
needs = ["build", "lint"]
runs_on = ["linux", "verifier"]
[[jobs.verify.artifacts.download]]
from_job = "build"
name = "pkg"
into = "in/pkg.txt"
[[jobs.verify.steps]]
id = "check_pkg"
title = "Verify downloaded artifact"
run = '''{verify_cmd}'''
"#
    );

    let submitted = admin
        .submit_run(
            "admin-mtls-token",
            &SubmitRunRequest {
                workflow: workflow_toml,
                format: Some("toml".into()),
                vars: BTreeMap::new(),
                event: BTreeMap::new(),
            },
        )
        .await
        .unwrap();

    let status = wait_for_terminal_run(
        &admin,
        "admin-mtls-token",
        &submitted.run_id,
        Duration::from_secs(15),
    )
    .await;
    assert_eq!(status.status, Status::Passed);
    assert_eq!(status.summary.cases_passed, 3);
    assert_eq!(status.summary.cases_failed, 0);

    // 4. Verify v2 snapshot & SQLite history contain zero raw secret values.
    let snap_bytes = admin
        .get_run_snapshot("admin-mtls-token", &submitted.run_id)
        .await
        .unwrap();
    let snap_text = String::from_utf8(snap_bytes.clone()).unwrap();
    assert!(!snap_text.contains("super-secret-signing-key-999"));
    assert!(!snap_text.contains("must-never-appear-anywhere"));
    let decoded = v2::decode(&snap_bytes).unwrap();
    assert_eq!(decoded.status, Status::Passed);

    let runs = history.list_runs(&HistoryFilter::default()).unwrap();
    assert_eq!(runs.len(), 1);
    let detail = history.get_run(&submitted.run_id).unwrap().unwrap();
    assert_eq!(detail.artifacts.len(), 1);
    assert_eq!(detail.artifacts[0].name, "pkg");
    assert_eq!(detail.secret_audits.len(), 1);
    assert_eq!(detail.secret_audits[0].secret_name, "SIGNING_KEY");

    let db_raw = std::fs::read(&history_db).unwrap();
    assert!(
        !db_raw
            .windows("super-secret-signing-key-999".len())
            .any(|w| w == b"super-secret-signing-key-999")
    );

    let _ = a1_tx.send(true);
    let _ = a2_tx.send(true);
    let _ = hub_shut_tx.send(true);
    a1_task.await.unwrap().unwrap();
    a2_task.await.unwrap().unwrap();
    hub_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn hub_redispatches_expired_lease_after_agent_crash_and_supports_distributed_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let cas_dir = dir.path().join("cas");

    let tls = hub_mtls_config();
    let acceptor = tls.build_acceptor().unwrap();

    let mut cfg = HubConfig::new(cas_dir.clone());
    cfg.admin_token = Some(SecretString::new("admin-resilience-tok"));
    cfg.registration_tokens = vec![SecretString::new("reg-resilience")];
    cfg.tls = Some(tls);
    cfg.coordinator = CoordinatorConfig {
        lease_ttl_ms: 400,
        heartbeat_interval_ms: 100,
        max_lease_redelivery: 2,
    };
    cfg.reaper_interval = Duration::from_millis(80);

    let state = Arc::new(HubState::from_config(cfg).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("https://127.0.0.1:{}", addr.port());

    let (hub_shut_tx, mut hub_shut_rx) = watch::channel(false);
    let hub_task = tokio::spawn(serve(listener, state, Some(acceptor), async move {
        let _ = hub_shut_rx.changed().await;
    }));

    let mtls = agent_mtls_config();
    let client = HubClient::new(&hub_url, Some(&mtls)).unwrap();

    // 1. Register a "crashing" agent that claims the lease and then goes completely silent.
    let dead_agent = client
        .register(&AgentRegisterRequest {
            name: "agent-crasher".into(),
            labels: vec!["worker".into()],
            max_concurrency: 1,
            registration_token: Some("reg-resilience".into()),
        })
        .await
        .unwrap();

    let fast_wf = r#"
schema_version = 1
title = "Crash recovery"

[jobs.work]
title = "Work"
runs_on = ["worker"]
[[jobs.work.steps]]
id = "s1"
title = "Echo"
run = "echo recovered-ok"
"#;
    let sub1 = client
        .submit_run(
            "admin-resilience-tok",
            &SubmitRunRequest {
                workflow: fast_wf.into(),
                format: Some("toml".into()),
                vars: BTreeMap::new(),
                event: BTreeMap::new(),
            },
        )
        .await
        .unwrap();

    // Crashing agent grabs the lease and disappears without heartbeating or completing.
    let leased = client
        .poll(&dead_agent.agent_id, &dead_agent.agent_token)
        .await
        .unwrap();
    assert!(leased.assignment.is_some());

    // Start a healthy agent that will pick up the re-dispatched job once the 400ms lease expires.
    let (healthy_tx, mut healthy_rx) = watch::channel(false);
    let mut healthy_cfg = AgentConfig::new(&hub_url, "agent-healthy", vec!["worker".into()]);
    healthy_cfg.registration_token = Some(SecretString::new("reg-resilience"));
    healthy_cfg.tls = Some(agent_mtls_config());
    healthy_cfg.poll_interval = Duration::from_millis(50);
    let healthy_task = tokio::spawn(run_agent(healthy_cfg, async move {
        let _ = healthy_rx.changed().await;
    }));

    let recovered = wait_for_terminal_run(
        &client,
        "admin-resilience-tok",
        &sub1.run_id,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(
        recovered.status,
        Status::Passed,
        "expected expired lease to be re-dispatched and pass on healthy agent"
    );

    // 2. Distributed cancellation of a long-running job via hub cancel + agent heartbeat.
    #[cfg(windows)]
    let sleep_cmd = "ping -n 30 127.0.0.1 >nul";
    #[cfg(not(windows))]
    let sleep_cmd = "sleep 30";

    let slow_wf = format!(
        r#"
schema_version = 1
title = "Cancel test"

[jobs.long_job]
title = "Long job"
runs_on = ["worker"]
[[jobs.long_job.steps]]
id = "wait"
title = "Wait"
run = "{sleep_cmd}"
"#
    );

    let sub2 = client
        .submit_run(
            "admin-resilience-tok",
            &SubmitRunRequest {
                workflow: slow_wf,
                format: Some("toml".into()),
                vars: BTreeMap::new(),
                event: BTreeMap::new(),
            },
        )
        .await
        .unwrap();

    // Wait until the healthy agent holds the active lease.
    let lease_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(st) = client
            .get_run_status("admin-resilience-tok", &sub2.run_id)
            .await
            && st.active_leases >= 1
        {
            break;
        }
        assert!(tokio::time::Instant::now() < lease_deadline);
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    client
        .cancel_run("admin-resilience-tok", &sub2.run_id)
        .await
        .unwrap();

    let cancelled = wait_for_terminal_run(
        &client,
        "admin-resilience-tok",
        &sub2.run_id,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(cancelled.status, Status::Cancelled);

    let _ = healthy_tx.send(true);
    let _ = hub_shut_tx.send(true);
    healthy_task.await.unwrap().unwrap();
    hub_task.await.unwrap().unwrap();
}
