// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;

use kat0_pipeline_engine::{OciRuntimeName, SandboxBackend, SecretString, ServiceReadyCheck};

use super::*;

#[test]
fn parses_docker_and_podman_published_port_outputs() {
    assert_eq!(parse_published_port("127.0.0.1:49153\n"), Some(49153));
    assert_eq!(
        parse_published_port("[::]:55000\n127.0.0.1:41234\n"),
        Some(41234)
    );
    assert_eq!(parse_published_port("0.0.0.0:32768"), Some(32768));
    assert_eq!(parse_published_port(""), None);
    assert_eq!(parse_published_port("127.0.0.1:0"), None);
}

#[cfg(unix)]
#[tokio::test]
async fn service_manager_starts_probes_readiness_and_tears_down_zero_orphans_on_ok_fail_timeout_and_cancel()
 {
    // Bind a real ephemeral loopback TCP listener to exercise real TCP readiness probing.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        let _ = listener.accept().await;
    });

    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("oci-services.log");
    let fake_cli = dir.path().join("fake-oci.sh");
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> '{}'\n\
         case \"$1\" in\n\
           network)\n\
             exit 0\n\
             ;;\n\
           rm)\n\
             exit 0\n\
             ;;\n\
           port)\n\
             printf '127.0.0.1:{tcp_port}\\n'\n\
             exit 0\n\
             ;;\n\
           exec)\n\
             if [ \"$FAKE_EXEC_MODE\" = \"never_ready\" ]; then exit 1; fi\n\
             exit 0\n\
             ;;\n\
           run)\n\
             case \"$*\" in\n\
               *fail-svc*)\n\
                 printf 'cannot start fail-svc secret=svc-secret-99\\n' >&2\n\
                 exit 1\n\
                 ;;\n\
             esac\n\
             printf 'cid-12345\\n'\n\
             exit 0\n\
             ;;\n\
         esac\n\
         exit 0\n",
        log_file.display()
    );
    crate::test_support::install_executable_script(&fake_cli, &script).unwrap();

    let redactor = Arc::new(Mutex::new({
        let mut r = SecretRedactor::new();
        r.register(&SecretString::new("svc-secret-99"));
        r
    }));

    // 1. Success path (native job): TCP ready check + exec ready check + reverse teardown.
    let mut services_ok = BTreeMap::new();
    services_ok.insert(
        "db".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/postgres:17-alpine".to_owned(),
            image_digest: None,
            engine_cli: Some("docker".to_owned()),
            oci_runtime: OciRuntimeName::default(),
            ports: vec![5432],
            env: BTreeMap::from([("POSTGRES_PASSWORD".to_owned(), "svc-secret-99".to_owned())]),
            command: None,
            ready_check: Some(ServiceReadyCheck {
                tcp_port: Some(5432),
                command: None,
                interval_ms: 100,
            }),
            startup_timeout_ms: 5_000,
        },
    );
    services_ok.insert(
        "cache".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/redis:7-alpine".to_owned(),
            image_digest: None,
            engine_cli: Some("docker".to_owned()),
            oci_runtime: OciRuntimeName::default(),
            ports: vec![6379],
            env: BTreeMap::new(),
            command: None,
            ready_check: Some(ServiceReadyCheck {
                tcp_port: None,
                command: Some(vec!["redis-cli".to_owned(), "ping".to_owned()]),
                interval_ms: 100,
            }),
            startup_timeout_ms: 5_000,
        },
    );

    let (_tx, mut rx) = watch::channel(false);
    let active = start_job_services_impl(
        &JobServicesRequest {
            run_id: "r1",
            job_id: "j1",
            services: &services_ok,
            job_sandbox: &SandboxSpec::default(),
            strict_digests: false,
            redactor: &redactor,
        },
        &mut rx,
        Some(fake_cli.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
        active
            .injected_env()
            .get("KAT0_SERVICE_DB_HOST")
            .map(String::as_str),
        Some("127.0.0.1")
    );
    assert_eq!(
        active
            .injected_env()
            .get("KAT0_SERVICE_DB_PORT_5432")
            .map(String::as_str),
        Some(tcp_port.to_string().as_str())
    );
    assert_eq!(
        active
            .injected_env()
            .get("KAT0_SERVICE_CACHE_HOST")
            .map(String::as_str),
        Some("127.0.0.1")
    );
    let net_name = active.network_name().to_owned();
    active.shutdown().await;
    let _ = accept_task.await;

    let log1 = fs::read_to_string(&log_file).unwrap();
    assert!(
        !log1.contains("svc-secret-99"),
        "secret leaked in argv: {log1}"
    );
    assert!(log1.contains(&format!("network create {net_name}")));
    assert!(log1.contains(&format!("network rm {net_name}")));
    // Reverse teardown: `db` (started 2nd in BTreeMap after `cache`) removed before `cache`, then network.
    let rm_db_pos = log1.rfind("rm -f kat0-svc-r1-j1-db").unwrap();
    let rm_cache_pos = log1.rfind("rm -f kat0-svc-r1-j1-cache").unwrap();
    let rm_net_pos = log1.rfind(&format!("network rm {net_name}")).unwrap();
    assert!(rm_db_pos < rm_cache_pos && rm_cache_pos < rm_net_pos);

    // 2. Startup failure on 2nd service tears down 1st service, 2nd service, AND network, redacting secrets.
    fs::write(&log_file, "").unwrap();
    let mut services_fail = BTreeMap::new();
    services_fail.insert(
        "alpha".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/redis:7-alpine".to_owned(),
            image_digest: None,
            engine_cli: Some("docker".to_owned()),
            oci_runtime: OciRuntimeName::default(),
            ports: vec![6379],
            env: BTreeMap::new(),
            command: None,
            ready_check: None,
            startup_timeout_ms: 2_000,
        },
    );
    services_fail.insert(
        "fail-svc".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/redis:7-alpine".to_owned(),
            image_digest: None,
            engine_cli: Some("docker".to_owned()),
            oci_runtime: OciRuntimeName::default(),
            ports: vec![6380],
            env: BTreeMap::new(),
            command: None,
            ready_check: None,
            startup_timeout_ms: 2_000,
        },
    );
    let err = start_job_services_impl(
        &JobServicesRequest {
            run_id: "r2",
            job_id: "jfail",
            services: &services_fail,
            job_sandbox: &SandboxSpec::default(),
            strict_digests: false,
            redactor: &redactor,
        },
        &mut rx,
        Some(fake_cli.clone()),
    )
    .await
    .err()
    .unwrap();
    match err {
        ServiceStartError::Failed { kind, message } => {
            assert_eq!(kind, ProtocolFailureKind::Startup);
            assert!(
                !message.contains("svc-secret-99"),
                "secret leaked in error message: {message}"
            );
        }
        ServiceStartError::Cancelled => panic!("expected Startup error"),
    }
    let log2 = fs::read_to_string(&log_file).unwrap();
    assert!(log2.contains("rm -f kat0-svc-r2-jfail-fail-svc"), "{log2}");
    assert!(log2.contains("rm -f kat0-svc-r2-jfail-alpha"), "{log2}");
    assert!(log2.contains("network rm kat0-net-r2-jfail"), "{log2}");

    // 3. Readiness timeout tears down container AND network.
    let fake_timeout_cli = dir.path().join("fake-timeout-oci.sh");
    crate::test_support::install_executable_script(
        &fake_timeout_cli,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             if [ \"$1\" = \"exec\" ]; then exit 1; fi\n\
             if [ \"$1\" = \"port\" ]; then printf '127.0.0.1:49999\\n'; exit 0; fi\n\
             exit 0\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::write(&log_file, "").unwrap();

    let mut services_timeout = BTreeMap::new();
    services_timeout.insert(
        "slow".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/redis:7-alpine".to_owned(),
            image_digest: None,
            engine_cli: Some("docker".to_owned()),
            oci_runtime: OciRuntimeName::default(),
            ports: vec![6379],
            env: BTreeMap::new(),
            command: None,
            ready_check: Some(ServiceReadyCheck {
                tcp_port: None,
                command: Some(vec!["false".to_owned()]),
                interval_ms: 100,
            }),
            startup_timeout_ms: 300,
        },
    );
    let timeout_err = start_job_services_impl(
        &JobServicesRequest {
            run_id: "r3",
            job_id: "jtime",
            services: &services_timeout,
            job_sandbox: &SandboxSpec::default(),
            strict_digests: false,
            redactor: &redactor,
        },
        &mut rx,
        Some(fake_timeout_cli.clone()),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(
        timeout_err,
        ServiceStartError::Failed {
            kind: ProtocolFailureKind::Timeout,
            ..
        }
    ));
    let log3 = fs::read_to_string(&log_file).unwrap();
    assert!(log3.contains("rm -f kat0-svc-r3-jtime-slow"), "{log3}");
    assert!(log3.contains("network rm kat0-net-r3-jtime"), "{log3}");

    // 4. Cancellation (`SIGINT`/cancel_rx) during readiness wait tears down container AND network.
    fs::write(&log_file, "").unwrap();
    let mut services_cancel = services_timeout;
    services_cancel.get_mut("slow").unwrap().startup_timeout_ms = 10_000;
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    tokio::spawn(async move {
        sleep(Duration::from_millis(120)).await;
        let _ = cancel_tx.send(true);
    });
    let cancel_err = start_job_services_impl(
        &JobServicesRequest {
            run_id: "r4",
            job_id: "jcancel",
            services: &services_cancel,
            job_sandbox: &SandboxSpec::default(),
            strict_digests: false,
            redactor: &redactor,
        },
        &mut cancel_rx,
        Some(fake_timeout_cli),
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(cancel_err, ServiceStartError::Cancelled));
    let log4 = fs::read_to_string(&log_file).unwrap();
    assert!(log4.contains("rm -f kat0-svc-r4-jcancel-slow"), "{log4}");
    assert!(log4.contains("network rm kat0-net-r4-jcancel"), "{log4}");

    // 5. OCI-sandboxed job injects DNS alias + container port (instead of 127.0.0.1).
    let oci_sb = SandboxSpec {
        backend: SandboxBackend::Docker,
        image: Some("docker.io/library/alpine:3.21".to_owned()),
        ..SandboxSpec::default()
    };
    let mut services_oci = BTreeMap::new();
    services_oci.insert(
        "api-db".to_owned(),
        ServiceContainerSpec {
            image: "docker.io/library/postgres:17-alpine".to_owned(),
            image_digest: None,
            engine_cli: None,
            oci_runtime: OciRuntimeName::default(),
            ports: vec![5432],
            env: BTreeMap::new(),
            command: None,
            ready_check: None,
            startup_timeout_ms: 2_000,
        },
    );
    let active_oci = start_job_services_impl(
        &JobServicesRequest {
            run_id: "r5",
            job_id: "joci",
            services: &services_oci,
            job_sandbox: &oci_sb,
            strict_digests: false,
            redactor: &redactor,
        },
        &mut rx,
        Some(fake_cli),
    )
    .await
    .unwrap();
    assert_eq!(
        active_oci
            .injected_env()
            .get("KAT0_SERVICE_API_DB_HOST")
            .map(String::as_str),
        Some("api-db")
    );
    assert_eq!(
        active_oci
            .injected_env()
            .get("KAT0_SERVICE_API_DB_PORT_5432")
            .map(String::as_str),
        Some("5432")
    );
    active_oci.shutdown().await;
}

#[cfg(unix)]
#[test]
fn sync_drop_teardown_caps_cumulative_budget_across_multiple_hanging_commands() {
    let dir = tempfile::tempdir().unwrap();
    let hanging_cli = dir.path().join("hang-oci.sh");
    crate::test_support::install_executable_script(&hanging_cli, "#!/bin/sh\nsleep 30\n").unwrap();

    // 4 services (`kill` + `rm -f` each) + 1 `network rm` = 9 hanging commands.
    // With a 300ms cumulative cap, teardown must finish promptly instead of blocking 9 * 2s.
    let mut teardown_commands = Vec::new();
    teardown_commands.push(ServiceCommandPlan {
        program: "docker".into(),
        args: vec!["network".into(), "rm".into(), "kat0-net-cap".into()],
        env: BTreeMap::new(),
    });
    for i in 0..4 {
        teardown_commands.push(ServiceCommandPlan {
            program: "docker".into(),
            args: vec!["rm".into(), "-f".into(), format!("kat0-svc-cap-{i}")],
            env: BTreeMap::new(),
        });
    }

    let mut active = ActiveJobServices {
        network_name: "kat0-net-cap".into(),
        injected_env: BTreeMap::new(),
        teardown_commands,
        cleaned_up: false,
        program_override: Some(hanging_cli),
    };

    let started = Instant::now();
    active.run_sync_teardown_with_budget(Duration::from_millis(300));
    let elapsed = started.elapsed();
    assert!(active.cleaned_up);
    assert!(
        elapsed < Duration::from_secs(1),
        "cumulative sync teardown exceeded total budget: {elapsed:?}"
    );
}
