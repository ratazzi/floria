use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use floria_catalog::{
    resolve_catalog_surface, Binding, BindingScope, Catalog, CatalogError, CatalogSnapshot,
    EntrySelection, EntrySpec, Environment, FileBacking, ItemMetadata, OriginKind, OriginSource,
    Project, ProjectCheckout, ProjectCheckoutKind, Resource, ResourceCodec, ResourceKind,
    ResourceOrigin, ResourceSource, Surface, SurfaceFormat, SurfaceInput, SurfaceKind, ValueShape,
};
use floria_core::audit::{AuditAccessRecord, AuditLog};
use floria_core::authz::{Enforcement, PolicyMode, PolicyModeStatus};
use floria_discover::{
    classify_key, discover_git_checkouts, discover_many, DiscoveredContent, DiscoveredFileAction,
    DiscoveredFileKind, DiscoveryPlan, ExistingEnvironment, ExistingProject, ExistingSecret,
    ExistingSurface, GitCheckoutDiscovery, GitCheckoutMonitor, KeyClass, MonitoredGitCheckout,
    PortableProjectCandidate,
};
use floria_platform::{PeerAccess, SocketPeerVerifier};
use floria_ssh::ManagedKeyError;
use floria_store::{
    ManagedPlacement, NewSecret, SecretId, SecretOrigin, SecretRecord, SecretStore, StoreError,
};
use floria_surface::{
    checkout_link_issues, decode_source, ensure_file_surface_link_in_snapshot,
    file_surface_instances,
    managed_file_links, managed_item_target, managed_protected_file_link,
    protected_checkout_links, remove_excluded_protected_checkout_links,
    replace_regular_file_with_symlink_if_matches,
    replace_regular_file_with_symlink_if_unchanged,
    replace_symlink_with_file_if_target, restore_protected_checkout_links,
    validate_secret_bytes, ManagedLinkStatus as SurfaceManagedLinkStatus,
    ManagedMutationCoordinator, ManagedSymlink, SurfaceResolver,
};

use crate::protocol::{
    read_msg, write_msg, AccessHistoryEvent, AccessHistoryIdentity, AccessHistoryProcess,
    AccessHistorySsh, ActiveGrant, BackupReport, ControlCommand, ControlErrorBody, ControlOutcome,
    ControlRequest, ControlResponse, ControlResult, DiscoveryAppliedFile, DiscoveryApplyOutcome,
    DiscoveryApplyResult, DiscoveryImport, DiscoveryImportDestination, DiscoveryJobPhase,
    DiscoveryJobProgress, DiscoveryJobState, DiscoveryJobStatus, DiscoveryManagedItem,
    DiscoveryManagedItemKind, DiscoveryReferenceResolution, DiscoveryReferenceSource,
    DiagnosticsReport, DiscoveryReviewPlan, DiscoverySourceDisposition, HealthReport, ManagedLink,
    ManagedLinkStatus, ProjectCheckoutCandidate, ProjectCheckoutDiscovery,
    ProjectCheckoutInventory, ProtectedFile, ProtectedFileVersion, SecretValue, SshConfigStatus,
    RecoveryKeyReport, ReplicationEnrollment, ReplicationStatus, SshIdentity,
    StoreKeyRotationReport, WorkspaceSnapshot,
    SyncConflictReview, SyncDeliveryOutcome, SyncDomainStatus, SyncInboundBatch, SyncInboundReport,
    SyncOutboundBatch, SyncEnrollmentPreparation, SyncEnrollmentReview, SyncSettlementReport,
    SyncVaultActivation, SyncVaultBootstrap, SyncVaultDevice,
};

pub struct ControlServer {
    socket_path: PathBuf,
}

pub trait CatalogObserver: Send + Sync + 'static {
    fn catalog_changed(&self, snapshot: &CatalogSnapshot);
}

/// Runtime policy seam used by the local control plane. Production adapts the live
/// `SocketAgent`; tests can supply an in-memory adapter without starting FUSE or an agent socket.
pub trait RuntimePolicyController: Send + Sync + 'static {
    fn policy_mode(&self) -> PolicyModeStatus;
    fn set_policy_mode(
        &self,
        mode: PolicyMode,
        duration_secs: Option<u64>,
    ) -> io::Result<PolicyModeStatus>;
    fn active_grants(&self) -> io::Result<Vec<ActiveGrant>>;
    fn revoke_grant(&self, id: &str) -> io::Result<bool>;
    fn clear_grants(&self) -> io::Result<()>;
}

/// Read-only seam for enumerating public keys from an upstream SSH agent. The protocol and server
/// own the public DTO while production delegates SSH framing to `floria-agent`.
pub trait SshIdentityDiscovery: Send + Sync + 'static {
    fn discover(&self, endpoint: &Path) -> io::Result<Vec<SshIdentity>>;
}

/// Narrow seam for the explicit, user-triggered integration with `~/.ssh/config`.
pub trait SshConfigManager: Send + Sync + 'static {
    fn status(&self) -> io::Result<SshConfigStatus>;
    fn install(&self) -> io::Result<SshConfigStatus>;
    fn remove(&self) -> io::Result<SshConfigStatus>;
}

/// Narrow runtime seam for immutable backup operations.
///
/// The control plane owns only redacted counts and paths; encryption, locking, SQLite snapshots,
/// and verification remain inside the backup implementation.
pub trait BackupService: Send + Sync + 'static {
    fn create(&self, catalog: &Catalog, destination: &Path) -> Result<BackupReport, String>;
    fn verify(&self, backup: &Path) -> Result<BackupReport, String>;
}

/// Export the active store key as one independently passphrase-encrypted recovery file.
///
/// The implementation owns key retrieval, store verification, file permissions, overwrite
/// protection, and atomic publication. The control caller supplies only a new absolute path and
/// the passphrase it collected from the user.
pub trait RecoveryKeyExporter: Send + Sync + 'static {
    fn export(
        &self,
        destination: &Path,
        passphrase: &str,
    ) -> Result<RecoveryKeyReport, String>;

    /// Replace the store key with a fresh one; `destination` receives its recovery file, which
    /// is published before anything else changes.
    fn rotate_store_key(
        &self,
        _destination: &Path,
        _passphrase: &str,
    ) -> Result<StoreKeyRotationReport, String> {
        Err("store key rotation is not supported by this runtime".to_string())
    }
}

/// One deep, read-only health interface for every control-plane caller.
///
/// Production owns the platform checks; the control server only transports their redacted result.
pub trait RuntimeHealthReporter: Send + Sync + 'static {
    fn report(&self) -> HealthReport;
}

/// Export a shareable support bundle without exposing catalog, store, or plaintext internals.
///
/// Production owns collection, redaction, size limits, permissions, and atomic publication.
pub trait RuntimeDiagnosticsExporter: Send + Sync + 'static {
    fn export(
        &self,
        destination: &Path,
        include_paths: bool,
    ) -> Result<DiagnosticsReport, String>;
}

/// Runtime-owned replication lifecycle. The control plane transports paths, public enrollment
/// material, and redacted status; package keys, signatures, replay, and persistence remain behind
/// this interface.
pub trait RuntimeReplicationService: Send + Sync + 'static {
    fn status(&self) -> ReplicationStatus;
    fn create(&self, directory: &Path) -> Result<ReplicationStatus, String>;
    fn open(&self, directory: &Path) -> Result<ReplicationStatus, String>;
    fn sync(&self) -> Result<ReplicationStatus, String>;
    fn resolve_with_current(&self) -> Result<ReplicationStatus, String>;
    fn revoke_device(&self, device_id: &str) -> Result<ReplicationStatus, String>;
    fn request_reenrollment(&self) -> Result<ReplicationStatus, String>;
    fn disable(&self) -> Result<ReplicationStatus, String>;
    fn enrollment(&self) -> Result<ReplicationEnrollment, String>;
    fn enroll(&self, enrollment: ReplicationEnrollment) -> Result<ReplicationStatus, String>;
    /// Approve a pending sync-directory enrollment request by device id.
    fn approve(&self, device_id: &str) -> Result<ReplicationStatus, String>;
}

/// Account-independent encrypted-record seam for a platform transport such as CloudKit.
///
/// Implementations own the authenticated record journal and all projection rules. The local
/// control socket carries only opaque envelopes, verified ciphertext paths, and delivery results;
/// Swift never receives Catalog or Store authority through this interface.
pub trait RuntimeRecordSyncService: Send + Sync + 'static {
    fn status(&self) -> Result<SyncDomainStatus, String>;
    fn review_conflicts(&self) -> Result<Vec<SyncConflictReview>, String>;
    fn resolve_conflict(
        &self,
        entity_id: &str,
        selected_revision_id: &str,
        resolved_at: &str,
    ) -> Result<SyncDomainStatus, String>;
    fn vault_bootstrap(&self) -> Result<SyncVaultBootstrap, String>;
    fn validate_vault_bootstrap(
        &self,
        expected_vault_id: &str,
        bootstrap: SyncVaultBootstrap,
    ) -> Result<SyncVaultBootstrap, String>;
    fn prepare_vault_enrollment(
        &self,
        bootstrap: SyncVaultBootstrap,
        device_name: Option<String>,
        requested_at: &str,
    ) -> Result<SyncEnrollmentPreparation, String>;
    fn prepare_vault_reenrollment(
        &self,
        bootstrap: SyncVaultBootstrap,
        expected_fingerprint: &str,
        device_name: Option<String>,
        requested_at: &str,
    ) -> Result<SyncEnrollmentPreparation, String>;
    fn review_vault_enrollments(
        &self,
        bootstrap: SyncVaultBootstrap,
    ) -> Result<Vec<SyncEnrollmentReview>, String>;
    fn review_vault_devices(
        &self,
        bootstrap: SyncVaultBootstrap,
    ) -> Result<Vec<SyncVaultDevice>, String>;
    fn approve_vault_enrollment(
        &self,
        bootstrap: SyncVaultBootstrap,
        device_id: &str,
        expected_fingerprint: &str,
    ) -> Result<SyncVaultBootstrap, String>;
    fn revoke_vault_device(
        &self,
        bootstrap: SyncVaultBootstrap,
        device_id: &str,
        expected_fingerprint: &str,
    ) -> Result<SyncVaultBootstrap, String>;
    fn activate_vault(
        &self,
        bootstrap: SyncVaultBootstrap,
    ) -> Result<SyncVaultActivation, String>;
    fn next_outbound(&self, limit: usize) -> Result<SyncOutboundBatch, String>;
    fn settle_outbound(
        &self,
        outcomes: &[SyncDeliveryOutcome],
    ) -> Result<SyncSettlementReport, String>;
    fn apply_inbound(
        &self,
        catalog: &Catalog,
        batch: SyncInboundBatch,
        observed_at: &str,
    ) -> Result<SyncInboundReport, String>;
}

pub struct ControlRuntimeServices {
    pub mutations: Arc<ManagedMutationCoordinator>,
    pub observer: Arc<dyn CatalogObserver>,
    pub checkout_monitor: Arc<GitCheckoutMonitor>,
    pub policy: Arc<dyn RuntimePolicyController>,
    pub ssh_discovery: Arc<dyn SshIdentityDiscovery>,
    pub ssh_config: Arc<dyn SshConfigManager>,
    pub backup: Arc<dyn BackupService>,
    pub recovery_key: Arc<dyn RecoveryKeyExporter>,
    pub health: Arc<dyn RuntimeHealthReporter>,
    pub diagnostics: Arc<dyn RuntimeDiagnosticsExporter>,
    pub replication: Arc<dyn RuntimeReplicationService>,
    pub record_sync: Option<Arc<dyn RuntimeRecordSyncService>>,
    pub audit_log: Arc<AuditLog>,
    pub peer_verifier: Arc<dyn SocketPeerVerifier>,
}

#[derive(Clone, Default)]
struct ControlDependencies {
    store: Option<Arc<dyn SecretStore>>,
    mount_path: Option<PathBuf>,
    mutations: Option<Arc<ManagedMutationCoordinator>>,
    observer: Option<Arc<dyn CatalogObserver>>,
    checkout_monitor: Option<Arc<GitCheckoutMonitor>>,
    policy: Option<Arc<dyn RuntimePolicyController>>,
    ssh_discovery: Option<Arc<dyn SshIdentityDiscovery>>,
    ssh_config: Option<Arc<dyn SshConfigManager>>,
    backup: Option<Arc<dyn BackupService>>,
    recovery_key: Option<Arc<dyn RecoveryKeyExporter>>,
    health: Option<Arc<dyn RuntimeHealthReporter>>,
    diagnostics: Option<Arc<dyn RuntimeDiagnosticsExporter>>,
    replication: Option<Arc<dyn RuntimeReplicationService>>,
    record_sync: Option<Arc<dyn RuntimeRecordSyncService>>,
    audit_log: Option<Arc<AuditLog>>,
    discovery_jobs: Option<Arc<DiscoveryJobManager>>,
}

impl ControlServer {
    /// Start the catalog control socket. Each connection gets a dedicated request loop;
    /// authorization prompts continue to use the separate agent socket.
    pub fn start(
        path: &Path,
        catalog: Catalog,
        peer_verifier: Arc<dyn SocketPeerVerifier>,
    ) -> io::Result<Self> {
        Self::start_inner(path, catalog, ControlDependencies::default(), peer_verifier)
    }

    pub fn start_observed(
        path: &Path,
        catalog: Catalog,
        observer: Arc<dyn CatalogObserver>,
        peer_verifier: Arc<dyn SocketPeerVerifier>,
    ) -> io::Result<Self> {
        Self::start_inner(
            path,
            catalog,
            ControlDependencies { observer: Some(observer), ..ControlDependencies::default() },
            peer_verifier,
        )
    }

    pub fn start_runtime(
        path: &Path,
        catalog: Catalog,
        store: Arc<dyn SecretStore>,
        mount_path: PathBuf,
        observer: Arc<dyn CatalogObserver>,
        peer_verifier: Arc<dyn SocketPeerVerifier>,
    ) -> io::Result<Self> {
        Self::start_inner(
            path,
            catalog,
            ControlDependencies {
                store: Some(store),
                mount_path: Some(mount_path),
                observer: Some(observer),
                ..ControlDependencies::default()
            },
            peer_verifier,
        )
    }

    pub fn start_runtime_with_policy(
        path: &Path,
        catalog: Catalog,
        store: Arc<dyn SecretStore>,
        mount_path: PathBuf,
        observer: Arc<dyn CatalogObserver>,
        policy: Arc<dyn RuntimePolicyController>,
        peer_verifier: Arc<dyn SocketPeerVerifier>,
    ) -> io::Result<Self> {
        Self::start_inner(
            path,
            catalog,
            ControlDependencies {
                store: Some(store),
                mount_path: Some(mount_path),
                observer: Some(observer),
                policy: Some(policy),
                ..ControlDependencies::default()
            },
            peer_verifier,
        )
    }

    pub fn start_runtime_with_services(
        path: &Path,
        catalog: Catalog,
        store: Arc<dyn SecretStore>,
        mount_path: PathBuf,
        services: ControlRuntimeServices,
    ) -> io::Result<Self> {
        Self::start_inner(
            path,
            catalog,
            ControlDependencies {
                store: Some(store),
                mount_path: Some(mount_path),
                mutations: Some(services.mutations),
                observer: Some(services.observer),
                checkout_monitor: Some(services.checkout_monitor),
                policy: Some(services.policy),
                ssh_discovery: Some(services.ssh_discovery),
                ssh_config: Some(services.ssh_config),
                backup: Some(services.backup),
                recovery_key: Some(services.recovery_key),
                health: Some(services.health),
                diagnostics: Some(services.diagnostics),
                replication: Some(services.replication),
                record_sync: services.record_sync,
                audit_log: Some(services.audit_log),
                discovery_jobs: None,
            },
            services.peer_verifier,
        )
    }

    fn start_inner(
        path: &Path,
        catalog: Catalog,
        dependencies: ControlDependencies,
        peer_verifier: Arc<dyn SocketPeerVerifier>,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;

        let catalog = Arc::new(catalog);
        let discovery_jobs = dependencies
            .store
            .as_ref()
            .zip(dependencies.mount_path.as_ref())
            .map(|(store, mount_path)| {
                Arc::new(DiscoveryJobManager::new(
                    Arc::clone(&catalog),
                    Arc::clone(store),
                    mount_path.clone(),
                ))
            });
        let mutations = dependencies
            .mutations
            .clone()
            .unwrap_or_else(|| Arc::new(ManagedMutationCoordinator::new()));
        let dependencies =
            ControlDependencies { mutations: Some(mutations), discovery_jobs, ..dependencies };
        std::thread::Builder::new()
            .name("floria-control-accept".to_string())
            .spawn(move || accept_loop(listener, catalog, dependencies, peer_verifier))?;

        Ok(ControlServer { socket_path: path.to_path_buf() })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

fn accept_loop(
    listener: UnixListener,
    catalog: Arc<Catalog>,
    dependencies: ControlDependencies,
    peer_verifier: Arc<dyn SocketPeerVerifier>,
) {
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%error, "control socket accept failed");
                continue;
            }
        };
        let peer = match peer_verifier.verify(&stream) {
            Ok(peer) => peer,
            Err(error) => {
                tracing::warn!(%error, "rejecting untrusted control connection");
                continue;
            }
        };
        tracing::debug!(
            pid = peer.identity.pid,
            executable = ?peer.identity.exe_path,
            bundle_id = ?peer.identity.bundle_id,
            team_id = ?peer.identity.team_id,
            access = ?peer.access,
            "trusted control client connected"
        );
        let access = peer.access;
        let catalog = Arc::clone(&catalog);
        let dependencies = dependencies.clone();
        if let Err(error) = std::thread::Builder::new()
            .name("floria-control-conn".to_string())
            .spawn(move || {
                handle_connection(stream, catalog, dependencies, access)
            })
        {
            tracing::warn!(%error, "spawning control connection failed");
        }
    }
}

fn handle_connection(
    mut stream: UnixStream,
    catalog: Arc<Catalog>,
    dependencies: ControlDependencies,
    peer_access: PeerAccess,
) {
    loop {
        let request: ControlRequest = match read_msg(&mut stream) {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => {
                tracing::warn!(%error, "invalid control request");
                break;
            }
        };
        let outcome = if !command_allowed_for_peer(peer_access, &request.command) {
            tracing::warn!(
                access = ?peer_access,
                "read-only control peer attempted a privileged command"
            );
            ControlOutcome::Error {
                error: ControlErrorBody {
                    code: "permission_denied".to_string(),
                    message: "this Floria client is not authorized to change or export protected state"
                        .to_string(),
                },
            }
        } else {
            let services = DispatchServices {
                store: dependencies.store.as_deref(),
                store_arc: dependencies.store.as_ref(),
                mount_path: dependencies.mount_path.as_deref(),
                mutations: dependencies.mutations.as_deref(),
                policy: dependencies.policy.as_deref(),
                ssh_discovery: dependencies.ssh_discovery.as_deref(),
                ssh_config: dependencies.ssh_config.as_deref(),
                backup: dependencies.backup.as_deref(),
                recovery_key: dependencies.recovery_key.as_deref(),
                health: dependencies.health.as_deref(),
                diagnostics: dependencies.diagnostics.as_deref(),
                replication: dependencies.replication.as_deref(),
                record_sync: dependencies.record_sync.as_deref(),
                checkout_monitor: dependencies.checkout_monitor.as_deref(),
                audit_log: dependencies.audit_log.as_deref(),
                discovery_jobs: dependencies.discovery_jobs.as_deref(),
            };
            match dispatch_observed(
                &catalog,
                services,
                request.command,
                dependencies.observer.as_deref(),
            ) {
                Ok(result) => ControlOutcome::Ok { result },
                Err(error) => ControlOutcome::Error { error: error.body() },
            }
        };
        if let Err(error) = write_msg(
            &mut stream,
            &ControlResponse { request_id: request.request_id, outcome },
        ) {
            tracing::warn!(%error, "writing control response failed");
            break;
        }
    }
}

/// Commands exposed to the bundled command-line helper without interactive GUI intent.
///
/// This is deliberately narrower than [`is_read_only`]. Some operationally read-only commands
/// export cryptographic material or render secret plaintext, so mutation classification is not a
/// security authorization policy.
fn command_allowed_for_peer(access: PeerAccess, command: &ControlCommand) -> bool {
    access == PeerAccess::Full
        || matches!(
            command,
            ControlCommand::Ping
                | ControlCommand::Health
                | ControlCommand::PolicyModeGet
                | ControlCommand::GrantList
                | ControlCommand::AccessHistory { .. }
                | ControlCommand::ReplicationStatus
                | ControlCommand::ReplicationEnrollment
                | ControlCommand::Snapshot
                | ControlCommand::ProjectCheckoutInventory
                | ControlCommand::ProjectCheckoutInventoryIfChanged { .. }
                | ControlCommand::ProjectCheckoutDiscover { .. }
                | ControlCommand::SshConfigStatus
                | ControlCommand::ProtectedFiles
                | ControlCommand::ProtectedFileLookup { .. }
                | ControlCommand::ProtectedFileHistory { .. }
                | ControlCommand::ResourceUsage { .. }
        )
}

/// Commands known not to mutate catalog, store, generated files, or runtime policy state.
/// New commands deliberately default to mutating so a missed classification causes only an
/// idempotent refresh rather than leaving the daemon on stale policy.
fn is_read_only(command: &ControlCommand) -> bool {
    matches!(
        command,
        ControlCommand::Ping
            | ControlCommand::Health
            | ControlCommand::DiagnosticsExport { .. }
            | ControlCommand::PolicyModeGet
            | ControlCommand::GrantList
            | ControlCommand::AccessHistory { .. }
            | ControlCommand::BackupCreate { .. }
            | ControlCommand::BackupVerify { .. }
            | ControlCommand::RecoveryKeyExport { .. }
            | ControlCommand::ReplicationStatus
            | ControlCommand::ReplicationEnrollment
            | ControlCommand::RecordSyncStatus
            | ControlCommand::RecordSyncReviewConflicts
            | ControlCommand::RecordSyncVaultBootstrap
            | ControlCommand::RecordSyncValidateVaultBootstrap { .. }
            | ControlCommand::RecordSyncPrepareVaultEnrollment { .. }
            | ControlCommand::RecordSyncReviewVaultEnrollments { .. }
            | ControlCommand::RecordSyncReviewVaultDevices { .. }
            | ControlCommand::RecordSyncNextOutbound { .. }
            | ControlCommand::RecordSyncSettleOutbound { .. }
            | ControlCommand::Snapshot
            | ControlCommand::Discover { .. }
            | ControlCommand::DiscoverStart { .. }
            | ControlCommand::DiscoverStatus { .. }
            | ControlCommand::DiscoverCancel { .. }
            | ControlCommand::ProjectCheckoutInventory
            | ControlCommand::ProjectCheckoutInventoryIfChanged { .. }
            | ControlCommand::ProjectCheckoutDiscover { .. }
            | ControlCommand::SshAgentDiscover { .. }
            | ControlCommand::SshConfigStatus
            | ControlCommand::ProtectedFiles
            | ControlCommand::ProtectedFileLookup { .. }
            | ControlCommand::ProtectedFileHistory { .. }
            | ControlCommand::ResolveEnvironment { .. }
            | ControlCommand::ResourceUsage { .. }
    )
}

fn notify_observer(catalog: &Catalog, observer: Option<&dyn CatalogObserver>) {
    let Some(observer) = observer else { return };
    match catalog.snapshot() {
        Ok(snapshot) => observer.catalog_changed(&snapshot),
        Err(error) => tracing::warn!(%error, "loading catalog snapshot for observer failed"),
    }
}

#[derive(Debug)]
enum DispatchError {
    Catalog(CatalogError),
    Store(StoreError),
    SshKey(ManagedKeyError),
    Io { path: PathBuf, source: io::Error },
    Policy(io::Error),
    SshConfig(io::Error),
    Backup(String),
    RecoveryKey(String),
    Diagnostics(String),
    Replication(String),
    RecordSync(String),
    Validation(String),
    StoreUnavailable,
}

struct ManagedItemSettings {
    enforcement: Enforcement,
    metadata: ItemMetadata,
}

#[derive(Clone, Copy, Default)]
struct DispatchServices<'a> {
    store: Option<&'a dyn SecretStore>,
    store_arc: Option<&'a Arc<dyn SecretStore>>,
    mount_path: Option<&'a Path>,
    mutations: Option<&'a ManagedMutationCoordinator>,
    policy: Option<&'a dyn RuntimePolicyController>,
    ssh_discovery: Option<&'a dyn SshIdentityDiscovery>,
    ssh_config: Option<&'a dyn SshConfigManager>,
    backup: Option<&'a dyn BackupService>,
    recovery_key: Option<&'a dyn RecoveryKeyExporter>,
    health: Option<&'a dyn RuntimeHealthReporter>,
    diagnostics: Option<&'a dyn RuntimeDiagnosticsExporter>,
    replication: Option<&'a dyn RuntimeReplicationService>,
    record_sync: Option<&'a dyn RuntimeRecordSyncService>,
    checkout_monitor: Option<&'a GitCheckoutMonitor>,
    audit_log: Option<&'a AuditLog>,
    discovery_jobs: Option<&'a DiscoveryJobManager>,
}

impl DispatchError {
    fn body(&self) -> ControlErrorBody {
        match self {
            DispatchError::Catalog(error) => ControlErrorBody::from(error),
            DispatchError::Store(error) => ControlErrorBody::from(error),
            DispatchError::SshKey(error) => ControlErrorBody {
                code: "ssh_key".to_string(),
                message: error.to_string(),
            },
            DispatchError::Io { path, source } => ControlErrorBody {
                code: "io".to_string(),
                message: format!("I/O error on {}: {source}", path.display()),
            },
            DispatchError::Validation(message) => ControlErrorBody {
                code: "validation".to_string(),
                message: message.clone(),
            },
            DispatchError::Policy(error) => ControlErrorBody {
                code: if error.kind() == io::ErrorKind::InvalidInput {
                    "validation".to_string()
                } else {
                    "policy_io".to_string()
                },
                message: error.to_string(),
            },
            DispatchError::SshConfig(error) => ControlErrorBody {
                code: if error.kind() == io::ErrorKind::InvalidInput {
                    "validation".to_string()
                } else {
                    "ssh_config_io".to_string()
                },
                message: error.to_string(),
            },
            DispatchError::Backup(message) => ControlErrorBody {
                code: "backup".to_string(),
                message: message.clone(),
            },
            DispatchError::RecoveryKey(message) => ControlErrorBody {
                code: "recovery_key".to_string(),
                message: message.clone(),
            },
            DispatchError::Diagnostics(message) => ControlErrorBody {
                code: "diagnostics".to_string(),
                message: message.clone(),
            },
            DispatchError::Replication(message) => ControlErrorBody {
                code: "replication".to_string(),
                message: message.clone(),
            },
            DispatchError::RecordSync(message) => ControlErrorBody {
                code: "record_sync".to_string(),
                message: message.clone(),
            },
            DispatchError::StoreUnavailable => ControlErrorBody {
                code: "secret_store_unavailable".to_string(),
                message: "secret store is unavailable on this control server".to_string(),
            },
        }
    }
}

impl From<CatalogError> for DispatchError {
    fn from(error: CatalogError) -> Self {
        DispatchError::Catalog(error)
    }
}

impl From<StoreError> for DispatchError {
    fn from(error: StoreError) -> Self {
        DispatchError::Store(error)
    }
}

impl From<ManagedKeyError> for DispatchError {
    fn from(error: ManagedKeyError) -> Self {
        DispatchError::SshKey(error)
    }
}

mod checkouts;
mod discovery;
mod discovery_jobs;
mod discovery_reference;
mod dispatch;
mod history;
mod managed_links;
mod projects;
mod protected_files;
mod resources;
mod security_defaults;
mod ssh;

use checkouts::*;
use discovery::*;
use discovery_jobs::*;
use discovery_reference::*;
use dispatch::*;
use history::*;
use managed_links::*;
use projects::*;
use protected_files::*;
use resources::*;
use ssh::*;

#[cfg(test)]
mod tests;
