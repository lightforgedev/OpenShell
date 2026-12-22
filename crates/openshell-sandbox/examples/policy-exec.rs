// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Test launcher: run a command under the capability-free child sandbox
//! with a production-shaped filesystem policy.
//!
//! It calls the same `prepare_capability_free` and `enforce` functions the
//! workload launcher applies to every agent child (the capability-free
//! Landlock baseline, then the policy ruleset, then seccomp), as the current
//! unprivileged user, and then execs the command. Used by the Docker-gated
//! connected folder test in `openshell-driver-docker`; not shipped.
//!
//! Usage: `policy-exec <command> [args...]`

#[cfg(target_os = "linux")]
fn main() -> miette::Result<()> {
    use std::os::unix::process::CommandExt as _;
    use std::path::PathBuf;

    use openshell_core::policy::{
        FilesystemPolicy, LandlockCompatibility, LandlockPolicy, NetworkPolicy, ProcessPolicy,
        SandboxPolicy,
    };

    let mut args = std::env::args().skip(1);
    let Some(program) = args.next() else {
        return Err(miette::miette!("usage: policy-exec <command> [args...]"));
    };
    let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect::<Vec<_>>();
    // The Connect agent policy's filesystem shape.
    let policy = SandboxPolicy {
        version: 1,
        filesystem: FilesystemPolicy {
            read_only: paths(&[
                "/bin",
                "/sbin",
                "/usr",
                "/lib",
                "/opt",
                "/etc",
                "/proc",
                "/dev/urandom",
                "/var/log",
            ]),
            read_write: paths(&["/sandbox", "/tmp", "/dev/null", "/dev/pts"]),
            include_workdir: false,
        },
        network: NetworkPolicy::default(),
        landlock: LandlockPolicy {
            compatibility: LandlockCompatibility::HardRequirement,
        },
        process: ProcessPolicy::default(),
    };
    let prepared = openshell_sandbox::sandbox::linux::prepare_capability_free(&policy, None)?;
    openshell_sandbox::sandbox::linux::enforce(prepared)?;
    let error = std::process::Command::new(program).args(args).exec();
    Err(miette::miette!("exec failed: {error}"))
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("policy-exec is only supported on Linux");
    std::process::exit(2);
}
