// SPDX-License-Identifier: AGPL-3.0-only

#![no_main]

use std::collections::BTreeMap;

use kat0_pipeline_engine::{
    OciRuntimeName, SandboxBackend, SandboxDriverAction, SandboxDriverManifest,
    SandboxDriverRequest, SandboxDriverResponse, SandboxInvocationPlan, SandboxMountRequest,
    SandboxSpec, validate_sandbox_cli, validate_sandbox_digest,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_sandbox_digest(text);
        let _ = validate_sandbox_cli(text);
        let _ = OciRuntimeName::parse(text);
        let _ = SandboxDriverManifest::parse_toml(text);
        let _ = SandboxDriverManifest::parse_json(text);
        let _ = SandboxDriverRequest::decode_line(text);
        let _ = SandboxDriverResponse::decode_line(text);

        let parsed = toml::from_str::<SandboxSpec>(text)
            .ok()
            .or_else(|| serde_json::from_str::<SandboxSpec>(text).ok());

        if let Some(spec) = parsed {
            let _ = spec.validate(false);
            let _ = spec.validate(true);

            let parts: Vec<&str> = text.split('\n').collect();
            let container_name = parts.first().copied().unwrap_or("kat0-fuzz").to_owned();
            let ws = parts.get(1).copied().unwrap_or("/tmp/ws").to_owned();
            let out = parts.get(2).copied().unwrap_or("/tmp/out").to_owned();
            let art = parts.get(3).copied().unwrap_or("/tmp/art").to_owned();
            let subdir = parts.get(4).map(|s| (*s).to_owned());

            let req = SandboxMountRequest {
                container_name,
                workspace_host_path: ws,
                output_host_dir: out,
                artifacts_host_dir: art,
                working_subdir: subdir,
                command_argv: parts.iter().skip(5).take(8).map(|s| (*s).to_owned()).collect(),
                env: BTreeMap::from([("FUZZ_SECRET".to_owned(), "secret-value".to_owned())]),
                strict_digests: false,
            };

            if spec.backend == SandboxBackend::External {
                if let Ok(rpc_req) = SandboxDriverRequest::from_mount_request(
                    SandboxDriverAction::Run,
                    &spec,
                    &req,
                ) && let Ok(encoded) = rpc_req.encode_line()
                {
                    // Security invariant: secret values must NEVER appear in RPC JSON.
                    assert!(!encoded.contains("secret-value"));
                }
            } else if let Ok(plan) = SandboxInvocationPlan::build(&spec, &req) {
                // Security invariant: secret values must NEVER appear in argv.
                assert!(plan.args.iter().all(|arg| !arg.contains("secret-value")));
            }
        }
    }
});
