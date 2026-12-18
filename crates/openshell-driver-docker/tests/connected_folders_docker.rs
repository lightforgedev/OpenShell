// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Docker-gated end-to-end check of the connected folder mechanism.
//!
//! Ignored by default. Run with a local Docker daemon:
//! `cargo test -p openshell-driver-docker --test connected_folders_docker -- --ignored`
//!
//! Every resource uses a unique `openshell-cf-it-*` name and is removed by
//! exact name, including on failure.

use std::path::Path;
use std::process::Command;

use bollard::Docker;
use openshell_driver_docker::connected_folders::{
    DEFAULT_HELPER_IMAGE, DockerHostKind, HelperOp, run_helper, share_dir,
};

struct Cleanup {
    container: String,
    sandbox_id: String,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .output();
        // Remove the share through a fresh runtime: Drop cannot await.
        let sandbox_id = self.sandbox_id.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let docker = docker();
                let _ = run_helper(
                    &docker,
                    DEFAULT_HELPER_IMAGE,
                    labels(),
                    &HelperOp::Remove { sandbox_id },
                )
                .await;
            });
        })
        .join();
    }
}

fn docker() -> Docker {
    let socket = openshell_driver_docker::detect_socket().expect("local Docker socket");
    Docker::connect_with_socket(socket.to_str().unwrap(), 120, bollard::API_DEFAULT_VERSION)
        .expect("connect to Docker")
}

fn labels() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::from([(
        "openshell.ai/test".to_string(),
        "connected-folders".to_string(),
    )])
}

fn docker_cli(args: &[&str]) -> (bool, String) {
    let output = Command::new("docker")
        .args(args)
        .output()
        .expect("docker CLI");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

fn sh(container: &str, script: &str) -> (bool, String) {
    docker_cli(&["exec", container, "sh", "-c", script])
}

fn container_pid(container: &str) -> i64 {
    let (ok, out) = docker_cli(&["inspect", "-f", "{{.State.Pid}}", container]);
    assert!(ok, "{out}");
    out.trim().parse().unwrap()
}

async fn attach(
    docker: &Docker,
    host_kind: DockerHostKind,
    sandbox_id: &str,
    name: &str,
    host_path: &str,
    container: &str,
) -> Result<(), tonic::Status> {
    run_helper(
        docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Attach {
            sandbox_id: sandbox_id.to_string(),
            name: name.to_string(),
            daemon_source: host_kind.daemon_path(host_path),
            container_pid: container_pid(container),
            container_target: "/sandbox/connected".to_string(),
        },
    )
    .await
}

#[tokio::test]
#[ignore = "requires a local Docker daemon with privileged containers"]
async fn connected_folder_attach_is_live_read_only_and_survives_restart() {
    let docker = docker();
    let info = docker.info().await.expect("docker info");
    let host_kind =
        DockerHostKind::detect(info.operating_system.as_deref(), info.os_type.as_deref())
            .expect("supported Docker platform");

    let suffix: u32 = rand::random();
    let sandbox_id = format!("cf-it-{suffix:08x}");
    let container = format!("openshell-cf-it-{suffix:08x}");
    let _cleanup = Cleanup {
        container: container.clone(),
        sandbox_id: sandbox_id.clone(),
    };

    // Host folder: canonical path (macOS temp dirs live under /private).
    let temp = tempfile::TempDir::new().unwrap();
    let host_dir = temp.path().canonicalize().unwrap().join("docs");
    std::fs::create_dir(&host_dir).unwrap();
    std::fs::write(host_dir.join("probe.txt"), "v1\n").unwrap();
    let host_path = host_dir.to_str().unwrap().to_string();

    // Share exists before the container is created.
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure share");

    let mount = format!(
        "type=bind,source={},target=/sandbox/connected,readonly,bind-propagation=rslave",
        share_dir(&sandbox_id)
    );
    let (ok, out) = docker_cli(&[
        "run",
        "-d",
        "--name",
        &container,
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "1000:1000",
        "--mount",
        &mount,
        "alpine:3.22",
        "sleep",
        "600",
    ]);
    assert!(ok, "create target: {out}");

    // Attach into the running container.
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("attach");
    let (ok, out) = sh(&container, "cat /sandbox/connected/docs/probe.txt");
    assert!(ok && out.contains("v1"), "{out}");

    // Read-only even for a world-writable file.
    let mut perms = std::fs::metadata(host_dir.join("probe.txt"))
        .unwrap()
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o666);
    std::fs::set_permissions(host_dir.join("probe.txt"), perms).unwrap();
    let (ok, out) = sh(&container, "echo x >> /sandbox/connected/docs/probe.txt");
    assert!(!ok, "write must be refused");
    assert!(out.contains("Read-only file system"), "{out}");
    let (ok, out) = sh(&container, "touch /sandbox/connected/docs/new-from-sandbox");
    assert!(!ok && out.contains("Read-only file system"), "{out}");

    // Host-created files are visible without restart.
    std::fs::write(host_dir.join("new.txt"), "fresh\n").unwrap();
    let mut seen = false;
    for _ in 0..10 {
        let (_, out) = sh(&container, "ls /sandbox/connected/docs");
        if out.contains("new.txt") {
            seen = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert!(seen, "host-created file must be visible");

    // Symlinked paths are refused.
    let link = temp.path().canonicalize().unwrap().join("docs-link");
    std::os::unix::fs::symlink(&host_dir, &link).unwrap();
    let error = attach(
        &docker,
        host_kind,
        &sandbox_id,
        "linked",
        link.to_str().unwrap(),
        &container,
    )
    .await
    .expect_err("symlink must be refused");
    assert_eq!(error.code(), tonic::Code::FailedPrecondition, "{error:?}");
    let (ok, _) = sh(&container, "test -e /sandbox/connected/linked");
    assert!(!ok, "refused folder must not appear");

    // Detach while running.
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Detach {
            sandbox_id: sandbox_id.clone(),
            name: "docs".to_string(),
        },
    )
    .await
    .expect("detach");
    let (ok, _) = sh(&container, "test -e /sandbox/connected/docs/probe.txt");
    assert!(!ok, "detached folder must disappear");

    // Re-attach, then stop/start: replay (ensure + attach) restores it read-only.
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("re-attach");
    let started_before = docker_cli(&["inspect", "-f", "{{.State.StartedAt}}", &container]).1;
    let (ok, out) = docker_cli(&["stop", "-t", "1", &container]);
    assert!(ok, "{out}");
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Ensure {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("ensure before start");
    let (ok, out) = docker_cli(&["start", &container]);
    assert!(ok, "{out}");
    assert_ne!(
        started_before,
        docker_cli(&["inspect", "-f", "{{.State.StartedAt}}", &container]).1
    );
    attach(
        &docker,
        host_kind,
        &sandbox_id,
        "docs",
        &host_path,
        &container,
    )
    .await
    .expect("replay after start");
    let (ok, out) = sh(&container, "cat /sandbox/connected/docs/new.txt");
    assert!(ok && out.contains("fresh"), "{out}");
    let (ok, out) = sh(&container, "echo x >> /sandbox/connected/docs/probe.txt");
    assert!(!ok && out.contains("Read-only file system"), "{out}");

    // Remove clears the share directory.
    let (ok, out) = docker_cli(&["rm", "-f", &container]);
    assert!(ok, "{out}");
    run_helper(
        &docker,
        DEFAULT_HELPER_IMAGE,
        labels(),
        &HelperOp::Remove {
            sandbox_id: sandbox_id.clone(),
        },
    )
    .await
    .expect("remove share");
    assert!(!Path::new(&host_path).join("new-from-sandbox").exists());
}
