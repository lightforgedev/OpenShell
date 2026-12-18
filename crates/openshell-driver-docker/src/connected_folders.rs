// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connected folders: read-only host folders attached to running Docker
//! sandboxes without a restart.
//!
//! Every sandbox created while the feature is enabled gets one driver-owned
//! bind of `/var/lib/openshell-connected/<sandbox_id>` (a path inside the
//! Docker daemon's mount namespace) at `<workspace>/connected`, read-only with
//! `rslave` propagation. The share directory is a self-bind made `rshared`.
//!
//! Attach runs a short-lived privileged helper container that enters the
//! daemon's mount namespace and binds the host folder into a private stage
//! directory, remounts it read-only, makes it private and moves it into the
//! share. The running sandbox receives an already read-only mount through
//! propagation. Detach lazily unmounts it.
//!
//! The helper never receives a shell string built from input: it runs a fixed
//! script and every value is a separate, driver-validated argv entry.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use bollard::Docker;
use bollard::models::{
    ContainerCreateBody, HostConfig, Mount, MountBindOptions, MountBindOptionsPropagationEnum,
    MountTypeEnum,
};
use bollard::query_parameters::{CreateContainerOptionsBuilder, RemoveContainerOptionsBuilder};
use futures::StreamExt;
use tonic::Status;

/// Root of the per-sandbox share directories inside the daemon's mount namespace.
pub const VM_ROOT: &str = "/var/lib/openshell-connected";
/// Directory name under the workspace root where connected folders appear.
pub const MOUNT_DIR_NAME: &str = "connected";
/// Container label marking sandboxes created with the share bind.
pub const LABEL_CONNECTED_FOLDERS: &str = "openshell.ai/connected-folders";
/// Value of [`LABEL_CONNECTED_FOLDERS`] for the current share layout.
pub const LABEL_CONNECTED_FOLDERS_VALUE: &str = "v1";
/// Isolation-role label value for helper containers.
pub const LABEL_ISOLATION_ROLE_CONNECTED_FOLDERS: &str = "connected-folders";
/// Pinned helper image (`alpine:3.22`). It must provide `sh`, `pidof` and
/// `nsenter`; mount tools come from the daemon's own mount namespace.
pub const DEFAULT_HELPER_IMAGE: &str =
    "alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f";
/// Maximum connected folders per sandbox.
pub const MAX_CONNECTED_FOLDERS: usize = 16;
/// Maximum folder name length.
pub const MAX_NAME_LEN: usize = 40;
/// Maximum host path length.
pub const MAX_HOST_PATH_LEN: usize = 1024;
const MAX_SANDBOX_ID_LEN: usize = 128;
const HELPER_TIMEOUT: Duration = Duration::from_mins(1);

/// Operator policy for connected folders, configured under
/// `[openshell.drivers.docker.connected_folders]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectedFoldersConfig {
    /// Host directories under which folders may be attached. Required when
    /// the feature is enabled. A root itself is never attachable.
    pub allowed_roots: Vec<PathBuf>,
    /// Extra denied host paths. Each denies its subtree and its ancestors.
    pub denied_paths: Vec<PathBuf>,
    /// Helper image reference. Must be pinned by digest. Defaults to
    /// [`DEFAULT_HELPER_IMAGE`].
    pub helper_image: Option<String>,
}

impl ConnectedFoldersConfig {
    /// Validate operator configuration. Called only when the feature is enabled.
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_roots.is_empty() {
            return Err(
                "connected_folders.allowed_roots must list at least one host directory".into(),
            );
        }
        for root in &self.allowed_roots {
            normalize_host_path(&path_str(root)?)
                .map_err(|error| format!("connected_folders.allowed_roots: {error}"))?;
            if root == Path::new("/") {
                return Err("connected_folders.allowed_roots must not contain '/'".into());
            }
        }
        for denied in &self.denied_paths {
            normalize_host_path(&path_str(denied)?)
                .map_err(|error| format!("connected_folders.denied_paths: {error}"))?;
        }
        if let Some(image) = self.helper_image.as_deref()
            && !is_digest_pinned(image)
        {
            return Err(
                "connected_folders.helper_image must be pinned by a full @sha256:<64 hex> digest"
                    .into(),
            );
        }
        Ok(())
    }

    #[must_use]
    pub fn helper_image(&self) -> &str {
        self.helper_image.as_deref().unwrap_or(DEFAULT_HELPER_IMAGE)
    }

    pub fn policy(&self) -> Result<FolderPolicy, String> {
        Ok(FolderPolicy {
            roots: self
                .allowed_roots
                .iter()
                .map(|root| path_str(root))
                .collect::<Result<_, _>>()?,
            extra_denied: self
                .denied_paths
                .iter()
                .map(|path| path_str(path))
                .collect::<Result<_, _>>()?,
        })
    }
}

/// `true` when `image` ends in `@sha256:` followed by exactly 64 lowercase hex digits.
#[must_use]
pub fn is_digest_pinned(image: &str) -> bool {
    let Some((name, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    !name.is_empty()
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn path_str(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

/// Validate a connected folder name: `[a-z0-9-]{1,40}`.
pub fn validate_folder_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(format!(
            "connected folder name must be 1-{MAX_NAME_LEN} characters"
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err("connected folder name may contain only [a-z0-9-]".into());
    }
    Ok(())
}

/// Require an absolute, lexically canonical host path: no empty, `.` or `..`
/// segments, no trailing slash, no control characters.
pub fn normalize_host_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("host path is required".into());
    }
    if path.len() > MAX_HOST_PATH_LEN {
        return Err(format!(
            "host path exceeds maximum length ({MAX_HOST_PATH_LEN})"
        ));
    }
    if path.chars().any(char::is_control) {
        return Err("host path must not contain control characters".into());
    }
    if !path.starts_with('/') {
        return Err("host path must be absolute".into());
    }
    if path != "/" && (path.ends_with('/') || path.contains("//")) {
        return Err("host path must be canonical (no empty segments or trailing '/')".into());
    }
    for component in Path::new(path).components() {
        match component {
            Component::RootDir | Component::Normal(_) => {}
            _ => return Err("host path must not contain '.' or '..' segments".into()),
        }
    }
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("host path must not contain '.' or '..' segments".into());
    }
    Ok(path.to_string())
}

/// Host path policy: allowed roots plus the denylist.
#[derive(Debug, Clone)]
pub struct FolderPolicy {
    roots: Vec<String>,
    extra_denied: Vec<String>,
}

impl FolderPolicy {
    /// Check a normalized host path against the policy.
    ///
    /// Denied: anything outside every allowed root; an allowed root itself;
    /// `<root>/Library` and its subtree; every top-level dot-directory under a
    /// root and its subtree; configured denied paths and their subtrees; and
    /// any ancestor of a denied path. Denylist comparisons ignore ASCII case
    /// because macOS file systems are case-insensitive by default.
    pub fn check(&self, path: &str) -> Result<(), String> {
        let path = normalize_host_path(path)?;
        let lower = path.to_ascii_lowercase();
        if !self
            .roots
            .iter()
            .any(|root| is_strict_descendant(&path, root))
        {
            return Err("host path is outside the allowed connected folder roots".into());
        }
        // A root itself (and anything above one) is never attachable.
        for root in &self.roots {
            let root = root.to_ascii_lowercase();
            if lower == root || is_strict_descendant(&root, &lower) {
                return Err("host path is an allowed root or one of its ancestors".into());
            }
        }
        // Subtree denials: `<root>/Library` and configured denied paths.
        let mut denied: Vec<String> = self
            .roots
            .iter()
            .map(|root| format!("{}/library", root.to_ascii_lowercase()))
            .collect();
        denied.extend(self.extra_denied.iter().map(|p| p.to_ascii_lowercase()));
        for entry in &denied {
            if lower == *entry || is_strict_descendant(&lower, entry) {
                return Err(format!("host path is denied by policy ({entry})"));
            }
            if is_strict_descendant(entry, &lower) {
                return Err("host path is an ancestor of a denied path".into());
            }
        }
        // Top-level dot-directories under any root that contains the path.
        for root in self
            .roots
            .iter()
            .filter(|root| is_strict_descendant(&lower, &root.to_ascii_lowercase()))
        {
            let rest = &lower[root.len() + 1..];
            if rest.starts_with('.') {
                return Err("host path is inside a hidden top-level directory".into());
            }
        }
        Ok(())
    }
}

fn is_strict_descendant(path: &str, ancestor: &str) -> bool {
    path.len() > ancestor.len()
        && path.starts_with(ancestor)
        && path.as_bytes()[ancestor.len()] == b'/'
}

/// How host paths map into the Docker daemon's mount namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerHostKind {
    /// Docker Desktop shares host paths under `/host_mnt`.
    DockerDesktop,
    /// Native Linux daemon: host paths are used as-is.
    Native,
}

impl DockerHostKind {
    /// Classify from `docker info`. `None` means the platform is unsupported.
    #[must_use]
    pub fn detect(operating_system: Option<&str>, os_type: Option<&str>) -> Option<Self> {
        if os_type.is_some_and(|os| os != "linux") {
            return None;
        }
        if operating_system == Some("Docker Desktop") {
            Some(Self::DockerDesktop)
        } else {
            Some(Self::Native)
        }
    }

    /// Path of `host_path` inside the daemon's mount namespace.
    #[must_use]
    pub fn daemon_path(self, host_path: &str) -> String {
        match self {
            Self::DockerDesktop => format!("/host_mnt{host_path}"),
            Self::Native => host_path.to_string(),
        }
    }
}

/// Validate a sandbox ID before using it as a path segment.
pub fn validate_sandbox_id(sandbox_id: &str) -> Result<(), Status> {
    if sandbox_id.is_empty()
        || sandbox_id.len() > MAX_SANDBOX_ID_LEN
        || sandbox_id.starts_with('.')
        || !sandbox_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(Status::invalid_argument(
            "sandbox id is not usable for connected folders",
        ));
    }
    Ok(())
}

/// Share directory for one sandbox inside the daemon's mount namespace.
#[must_use]
pub fn share_dir(sandbox_id: &str) -> String {
    format!("{VM_ROOT}/{sandbox_id}")
}

/// Container path where connected folders appear.
pub fn container_target(workspace_root: &str) -> Result<String, Status> {
    let root = workspace_root.trim_end_matches('/');
    if !workspace_root.starts_with('/')
        || !root
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        || root.split('/').any(|segment| segment == "..")
    {
        return Err(Status::failed_precondition(
            "sandbox workspace path is not supported for connected folders",
        ));
    }
    Ok(format!("{root}/{MOUNT_DIR_NAME}"))
}

/// The driver-owned share mount added to every sandbox when enabled.
pub fn share_mount(sandbox_id: &str, workspace_root: &str) -> Result<Mount, Status> {
    validate_sandbox_id(sandbox_id)?;
    Ok(Mount {
        target: Some(container_target(workspace_root)?),
        source: Some(share_dir(sandbox_id)),
        typ: Some(MountTypeEnum::BIND),
        read_only: Some(true),
        bind_options: Some(MountBindOptions {
            propagation: Some(MountBindOptionsPropagationEnum::RSLAVE),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// `true` when an inspected mount is this sandbox's driver-owned share bind.
#[must_use]
pub fn is_share_mount(sandbox_id: &str, source: Option<&str>, destination: Option<&str>) -> bool {
    source == Some(share_dir(sandbox_id).as_str())
        && destination
            .is_some_and(|destination| destination.ends_with(&format!("/{MOUNT_DIR_NAME}")))
}

/// Outer script, run by the helper image's `sh`. `$1` is the inner script.
/// It locates the single `dockerd` process and enters its mount namespace.
const OUTER_SCRIPT: &str = r#"set -eu
inner=$1
shift
pid=$(pidof dockerd || true)
case "$pid" in
  ''|*' '*) echo "expected exactly one dockerd process" >&2; exit 20 ;;
esac
exec nsenter -t "$pid" -m -- /bin/sh -c "$inner" openshell-connected-folders "$@"
"#;

/// Inner script, run inside the daemon's mount namespace with the daemon
/// host's own `mount` tools. Every value arrives as a positional argument.
const INNER_SCRIPT: &str = r#"set -eu
ROOT=/var/lib/openshell-connected
STAGE=$ROOT/.stage

ensure_root() {
  mkdir -p "$ROOT" "$STAGE"
  if ! mountpoint -q "$STAGE"; then mount --bind "$STAGE" "$STAGE"; fi
  mount --make-private "$STAGE"
}

ensure_share() {
  share=$ROOT/$1
  mkdir -p "$share"
  if ! mountpoint -q "$share"; then mount --bind "$share" "$share"; fi
  mount --make-rshared "$share"
}

unmount_dir() {
  if mountpoint -q "$1"; then umount -l "$1"; fi
  if [ -d "$1" ]; then rmdir "$1" 2>/dev/null || true; fi
}

remove_share() {
  share=$ROOT/$1
  [ -d "$share" ] || return 0
  for dir in "$share"/*; do
    [ -d "$dir" ] || continue
    unmount_dir "$dir"
  done
  unmount_dir "$share"
}

op=$1
shift
case "$op" in
  init)
    ensure_root
    for dir in "$STAGE"/*; do
      [ -d "$dir" ] || continue
      unmount_dir "$dir"
    done
    for dir in "$ROOT"/*; do
      [ -d "$dir" ] || continue
      id=${dir##*/}
      keep=0
      for k in "$@"; do
        if [ "$k" = "$id" ]; then keep=1; fi
      done
      if [ "$keep" = 0 ]; then remove_share "$id"; fi
    done
    ;;
  ensure)
    ensure_root
    ensure_share "$1"
    ;;
  attach)
    id=$1; name=$2; src=$3; pid=$4; target=$5
    dst=$ROOT/$id/$name
    if [ ! -d "$src" ]; then
      unmount_dir "$dst"
      echo "host folder is not a directory visible to the Docker daemon" >&2
      exit 11
    fi
    real=$(realpath -e "$src" 2>/dev/null || true)
    if [ "$real" != "$src" ]; then
      unmount_dir "$dst"
      echo "host folder path is not canonical (symlink or alias)" >&2
      exit 10
    fi
    ensure_root
    ensure_share "$id"
    if ! mountpoint -q "$dst"; then
      stage=$STAGE/$id.$name
      unmount_dir "$stage"
      mkdir -p "$stage"
      mount --bind "$src" "$stage"
      if ! mount -o remount,bind,ro "$stage"; then
        unmount_dir "$stage"
        echo "failed to make connected folder read-only" >&2
        exit 14
      fi
      mount --make-private "$stage"
      mkdir -p "$dst"
      if ! mount --move "$stage" "$dst"; then
        unmount_dir "$stage"
        unmount_dir "$dst"
        echo "failed to move connected folder into the share" >&2
        exit 15
      fi
      rmdir "$stage" 2>/dev/null || true
    fi
    if [ "$pid" != 0 ]; then
      if ! grep -q " $target/$name ro[, ]" "/proc/$pid/mountinfo"; then
        unmount_dir "$dst"
        echo "connected folder did not propagate read-only into the sandbox" >&2
        exit 13
      fi
    fi
    ;;
  detach)
    unmount_dir "$ROOT/$1/$2"
    ;;
  remove)
    remove_share "$1"
    ;;
  *)
    echo "unknown operation" >&2
    exit 2
    ;;
esac
"#;

/// One helper invocation. Values are validated before construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelperOp {
    /// Create the root and stage, clear stale stages, and remove share
    /// directories whose sandbox is not in `keep`.
    Init { keep: Vec<String> },
    /// Create a sandbox's share directory and make it `rshared`.
    Ensure { sandbox_id: String },
    /// Attach one folder. `container_pid` 0 skips the in-sandbox check.
    Attach {
        sandbox_id: String,
        name: String,
        daemon_source: String,
        container_pid: i64,
        container_target: String,
    },
    /// Detach one folder.
    Detach { sandbox_id: String, name: String },
    /// Remove all folders and the share directory of one sandbox.
    Remove { sandbox_id: String },
}

impl HelperOp {
    /// Full container command: fixed scripts followed by argv values.
    #[must_use]
    pub fn command(&self) -> Vec<String> {
        let mut command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            OUTER_SCRIPT.to_string(),
            "openshell-connected-folders".to_string(),
            INNER_SCRIPT.to_string(),
        ];
        match self {
            Self::Init { keep } => {
                command.push("init".into());
                command.extend(keep.iter().cloned());
            }
            Self::Ensure { sandbox_id } => {
                command.extend(["ensure".into(), sandbox_id.clone()]);
            }
            Self::Attach {
                sandbox_id,
                name,
                daemon_source,
                container_pid,
                container_target,
            } => command.extend([
                "attach".into(),
                sandbox_id.clone(),
                name.clone(),
                daemon_source.clone(),
                container_pid.to_string(),
                container_target.clone(),
            ]),
            Self::Detach { sandbox_id, name } => {
                command.extend(["detach".into(), sandbox_id.clone(), name.clone()]);
            }
            Self::Remove { sandbox_id } => {
                command.extend(["remove".into(), sandbox_id.clone()]);
            }
        }
        command
    }

    fn sandbox_id(&self) -> Option<&str> {
        match self {
            Self::Init { .. } => None,
            Self::Ensure { sandbox_id }
            | Self::Attach { sandbox_id, .. }
            | Self::Detach { sandbox_id, .. }
            | Self::Remove { sandbox_id } => Some(sandbox_id),
        }
    }

    fn operation(&self) -> &'static str {
        match self {
            Self::Init { .. } => "init",
            Self::Ensure { .. } => "ensure",
            Self::Attach { .. } => "attach",
            Self::Detach { .. } => "detach",
            Self::Remove { .. } => "remove",
        }
    }
}

/// Map a helper exit code to a gRPC status.
#[must_use]
pub fn helper_exit_status(code: i64, log_tail: &str) -> Status {
    let detail = log_tail.lines().last().unwrap_or_default();
    match code {
        10 => Status::failed_precondition(
            "connected folder refused: host path must be canonical with no symlinks",
        ),
        11 => Status::failed_precondition(
            "connected folder refused: host path is not a directory visible to Docker (check Docker file sharing)",
        ),
        13 => Status::failed_precondition(
            "recreate_required: sandbox was created without a working connected folder share",
        ),
        20 => Status::unavailable("connected folders: Docker daemon process not found"),
        _ => Status::internal(format!(
            "connected folder helper failed (exit {code}): {}",
            detail.chars().take(256).collect::<String>()
        )),
    }
}

/// Run one helper container to completion and remove it.
#[allow(clippy::implicit_hasher)]
pub async fn run_helper(
    docker: &Docker,
    image: &str,
    labels: HashMap<String, String>,
    op: &HelperOp,
) -> Result<(), Status> {
    let suffix: u32 = rand::random();
    let name = format!(
        "openshell-connected-{}-{}-{suffix:08x}",
        op.operation(),
        op.sandbox_id().map_or("all", |id| &id[..id.len().min(12)])
    );
    let body = ContainerCreateBody {
        image: Some(image.to_string()),
        entrypoint: Some(Vec::new()),
        cmd: Some(op.command()),
        labels: Some(labels),
        network_disabled: Some(true),
        host_config: Some(HostConfig {
            privileged: Some(true),
            pid_mode: Some("host".to_string()),
            network_mode: Some("none".to_string()),
            auto_remove: Some(false),
            ..Default::default()
        }),
        ..Default::default()
    };
    docker
        .create_container(
            Some(CreateContainerOptionsBuilder::default().name(&name).build()),
            body,
        )
        .await
        .map_err(|error| Status::internal(format!("create connected folder helper: {error}")))?;
    let result = tokio::time::timeout(HELPER_TIMEOUT, async {
        docker
            .start_container(&name, None)
            .await
            .map_err(|error| Status::internal(format!("start connected folder helper: {error}")))?;
        let mut wait = docker.wait_container(
            &name,
            None::<bollard::query_parameters::WaitContainerOptions>,
        );
        let code = match wait.next().await {
            Some(Ok(response)) => response.status_code,
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
            Some(Err(error)) => {
                return Err(Status::internal(format!(
                    "wait for connected folder helper: {error}"
                )));
            }
            None => {
                return Err(Status::internal(
                    "connected folder helper exited without status",
                ));
            }
        };
        if code == 0 {
            return Ok(());
        }
        let log_tail = super::docker_container_log_tail(docker, &name).await;
        Err(helper_exit_status(code, &log_tail))
    })
    .await
    .unwrap_or_else(|_| {
        Err(Status::deadline_exceeded(
            "connected folder helper timed out",
        ))
    });
    let _ = docker
        .remove_container(
            &name,
            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
        )
        .await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> FolderPolicy {
        ConnectedFoldersConfig {
            allowed_roots: vec![PathBuf::from("/Users/dev")],
            denied_paths: vec![PathBuf::from("/Users/dev/work/secrets")],
            helper_image: None,
        }
        .policy()
        .unwrap()
    }

    #[test]
    fn folder_names_are_restricted() {
        assert!(validate_folder_name("docs").is_ok());
        assert!(validate_folder_name("a-1").is_ok());
        assert!(validate_folder_name(&"a".repeat(40)).is_ok());
        for bad in ["", "Docs", "a_b", "a/b", "..", "a b", &"a".repeat(41)] {
            assert!(validate_folder_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn host_paths_must_be_canonical() {
        assert!(normalize_host_path("/Users/dev/code").is_ok());
        for bad in [
            "",
            "relative/path",
            "/Users/dev/",
            "/Users//dev",
            "/Users/dev/./x",
            "/Users/dev/../x",
            "/Users/dev/x\n",
        ] {
            assert!(normalize_host_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn policy_allows_ordinary_folders_under_root() {
        let policy = policy();
        assert!(policy.check("/Users/dev/code").is_ok());
        assert!(policy.check("/Users/dev/code/project/.git").is_ok());
        assert!(policy.check("/Users/dev/work/other").is_ok());
    }

    #[test]
    fn policy_denies_root_outside_and_ancestors() {
        let policy = policy();
        assert!(policy.check("/Users/dev").is_err(), "root itself");
        assert!(policy.check("/Users").is_err(), "outside root");
        assert!(policy.check("/etc").is_err(), "outside root");
        assert!(policy.check("/Users/devx/code").is_err(), "sibling prefix");
        assert!(
            policy.check("/Users/dev/work").is_err(),
            "ancestor of a denied path"
        );
        assert!(policy.check("/Users/dev/work/secrets").is_err());
        assert!(policy.check("/Users/dev/work/secrets/a").is_err());
    }

    #[test]
    fn policy_denies_library_and_dot_dirs_case_insensitively() {
        let policy = policy();
        for denied in [
            "/Users/dev/Library",
            "/Users/dev/library/Keychains",
            "/Users/dev/LIBRARY/Application Support",
            "/Users/dev/.ssh",
            "/Users/dev/.aegis/connect",
            "/Users/dev/.config/gh",
            "/Users/dev/Work/Secrets",
        ] {
            assert!(policy.check(denied).is_err(), "{denied}");
        }
    }

    #[test]
    fn config_requires_roots_and_pinned_helper() {
        let mut config = ConnectedFoldersConfig::default();
        assert!(config.validate().is_err());
        config.allowed_roots = vec![PathBuf::from("/Users/dev")];
        assert!(config.validate().is_ok());
        config.helper_image = Some("alpine:3.22".into());
        assert!(config.validate().is_err());
        config.helper_image = Some("alpine@sha256:abc".into());
        assert!(config.validate().is_err(), "short digest");
        config.helper_image = Some(format!("alpine@sha256:{}", "A".repeat(64)));
        assert!(config.validate().is_err(), "uppercase digest");
        config.helper_image = Some(format!("alpine@sha256:{}x", "a".repeat(64)));
        assert!(config.validate().is_err(), "trailing garbage");
        config.helper_image = Some(format!("@sha256:{}", "a".repeat(64)));
        assert!(config.validate().is_err(), "no repository");
        config.helper_image = Some(DEFAULT_HELPER_IMAGE.into());
        assert!(config.validate().is_ok());
        assert!(is_digest_pinned(DEFAULT_HELPER_IMAGE));
        config.allowed_roots = vec![PathBuf::from("/")];
        assert!(config.validate().is_err());
        config.allowed_roots = vec![PathBuf::from("relative")];
        assert!(config.validate().is_err());
    }

    #[test]
    fn host_kind_translates_paths() {
        assert_eq!(
            DockerHostKind::detect(Some("Docker Desktop"), Some("linux")),
            Some(DockerHostKind::DockerDesktop)
        );
        assert_eq!(
            DockerHostKind::detect(Some("Ubuntu 24.04"), Some("linux")),
            Some(DockerHostKind::Native)
        );
        assert_eq!(
            DockerHostKind::detect(Some("Windows"), Some("windows")),
            None
        );
        assert_eq!(
            DockerHostKind::DockerDesktop.daemon_path("/Users/dev/code"),
            "/host_mnt/Users/dev/code"
        );
        assert_eq!(
            DockerHostKind::Native.daemon_path("/home/dev/code"),
            "/home/dev/code"
        );
    }

    #[test]
    fn share_mount_is_read_only_rslave_at_workspace_connected() {
        let mount = share_mount("abc-123", "/sandbox").unwrap();
        assert_eq!(
            mount.source.as_deref(),
            Some("/var/lib/openshell-connected/abc-123")
        );
        assert_eq!(mount.target.as_deref(), Some("/sandbox/connected"));
        assert_eq!(mount.typ, Some(MountTypeEnum::BIND));
        assert_eq!(mount.read_only, Some(true));
        assert_eq!(
            mount.bind_options.and_then(|options| options.propagation),
            Some(MountBindOptionsPropagationEnum::RSLAVE)
        );
        assert!(share_mount("../x", "/sandbox").is_err());
        assert!(share_mount(".stage", "/sandbox").is_err());
        assert!(container_target("/work space").is_err());
        assert_eq!(container_target("/work/").unwrap(), "/work/connected");
        assert!(is_share_mount(
            "abc-123",
            Some("/var/lib/openshell-connected/abc-123"),
            Some("/sandbox/connected")
        ));
        assert!(!is_share_mount(
            "abc-123",
            Some("/var/lib/openshell-connected/other"),
            Some("/sandbox/connected")
        ));
    }

    #[test]
    fn helper_command_passes_values_as_separate_argv() {
        let op = HelperOp::Attach {
            sandbox_id: "abc".into(),
            name: "docs".into(),
            daemon_source: "/host_mnt/Users/dev/my docs; rm -rf /".into(),
            container_pid: 42,
            container_target: "/sandbox/connected".into(),
        };
        let command = op.command();
        assert_eq!(&command[..2], &["/bin/sh", "-c"]);
        assert_eq!(command[2], OUTER_SCRIPT);
        assert_eq!(command[4], INNER_SCRIPT);
        assert_eq!(
            &command[5..],
            &[
                "attach",
                "abc",
                "docs",
                "/host_mnt/Users/dev/my docs; rm -rf /",
                "42",
                "/sandbox/connected"
            ]
        );
        // Neither script interpolates input into another shell string.
        assert!(!OUTER_SCRIPT.contains("eval"));
        assert!(!INNER_SCRIPT.contains("eval"));
    }

    #[test]
    fn helper_exit_codes_map_to_statuses() {
        assert_eq!(
            helper_exit_status(10, "").code(),
            tonic::Code::FailedPrecondition
        );
        assert!(
            helper_exit_status(13, "")
                .message()
                .starts_with("recreate_required")
        );
        assert_eq!(helper_exit_status(20, "").code(), tonic::Code::Unavailable);
        assert_eq!(helper_exit_status(1, "boom").code(), tonic::Code::Internal);
    }
}
