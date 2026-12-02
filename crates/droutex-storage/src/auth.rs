use crate::{Operation, Reply, Repository, StorageError, StorageErrorCode};
use droutex_common::{SecretRefId, UserId};
use droutex_security::EncryptedSecret;
use sqlx::SqliteConnection;

mod database;

pub const RECOVERY_CODE_COUNT: usize = 8;
const IDLE_SECONDS: i64 = 15 * 60;
const SESSION_SECONDS: i64 = 8 * 60 * 60;
const FRESH_SECONDS: i64 = 5 * 60;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementRole {
    Owner,
    Admin,
    Operator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagementPermission {
    ViewRedacted,
    RunApprovedDiagnostic,
    EditPolicy,
    PublishPolicy,
    ManageAccess,
}

impl ManagementRole {
    pub const fn allows(self, permission: ManagementPermission) -> bool {
        match permission {
            ManagementPermission::ViewRedacted | ManagementPermission::RunApprovedDiagnostic => {
                true
            }
            ManagementPermission::EditPolicy | ManagementPermission::PublishPolicy => {
                matches!(self, Self::Owner | Self::Admin)
            }
            ManagementPermission::ManageAccess => matches!(self, Self::Owner),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Operator => "operator",
        }
    }

    fn from_database(value: &str) -> Result<Self, StorageError> {
        match value {
            "owner" => Ok(Self::Owner),
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            _ => Err(StorageError::new(StorageErrorCode::CorruptData)),
        }
    }
}

/// Verified enrollment material produced inside the trusted Control Plane.
pub struct ManagementEnrollment {
    pub id: UserId,
    pub login: String,
    pub password_hash: String,
    pub factor: EncryptedSecret,
    pub step: i64,
    pub recovery: [[u8; 32]; RECOVERY_CODE_COUNT],
}

/// The caller must verify the password and factor before submitting a state change.
/// Commits compare the factor reference to invalidate work prepared before recovery.
pub struct ManagementCredential {
    pub user: UserId,
    pub password_hash: String,
    pub factor: SecretRefId,
}

/// Only digests of independent, high-entropy browser secrets cross this boundary.
pub struct ManagementSession {
    pub digest: [u8; 32],
    pub csrf_digest: [u8; 32],
    pub instance: [u8; 32],
    /// Monotonic seconds from the matching service instance.
    pub session_time: i64,
}

pub struct ManagementSessionProof {
    pub digest: [u8; 32],
    pub csrf_digest: Option<[u8; 32]>,
    pub instance: [u8; 32],
    pub now: i64,
    /// Monotonic seconds from the matching service instance.
    pub session_time: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagementActor {
    pub user: UserId,
    pub role: ManagementRole,
}

/// A replacement second factor and saved recovery-code digests.
pub struct ManagementRecovery {
    pub user: UserId,
    pub expected_factor: SecretRefId,
    pub consumed_code: [u8; 32],
    pub factor: EncryptedSecret,
    pub step: i64,
    pub now: i64,
    pub recovery: [[u8; 32]; RECOVERY_CODE_COUNT],
}

pub(crate) enum Read {
    Setup,
    Credential(String),
    Invite(String, [u8; 32], i64),
    Recovery(UserId, [u8; 32]),
    Session(ManagementSessionProof, ManagementPermission),
}

pub(crate) enum Snapshot {
    Setup(bool),
    Credential(Option<ManagementCredential>),
    Actor(ManagementActor),
    Available(bool),
}

pub(crate) enum Write {
    Bootstrap(ManagementEnrollment, i64),
    Invite {
        actor: ManagementSessionProof,
        digest: [u8; 32],
        login: String,
        role: ManagementRole,
    },
    Enroll(ManagementEnrollment, [u8; 32], i64),
    Login {
        user: UserId,
        expected_factor: SecretRefId,
        step: i64,
        session: ManagementSession,
        now: i64,
    },
    Recover(ManagementRecovery),
    Logout(ManagementSessionProof),
    ChangeAccess {
        actor: ManagementSessionProof,
        target: UserId,
        role: ManagementRole,
        enabled: bool,
    },
}

pub(crate) enum Command {
    Read(Read, Reply<Snapshot>),
    Write(Box<Write>, Reply<()>),
}

impl Command {
    pub(crate) fn abandoned(&self) -> bool {
        match self {
            Self::Read(_, reply) => reply.is_closed(),
            Self::Write(_, reply) => reply.is_closed(),
        }
    }

    pub(crate) fn reject(self, error: StorageError) {
        match self {
            Self::Read(_, reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Write(_, reply) => {
                let _ = reply.send(Err(error));
            }
        }
    }

    pub(crate) async fn execute(self, connection: &mut SqliteConnection) -> bool {
        match self {
            Self::Read(read, reply) => {
                let result = database::read(connection, read).await;
                crate::finish_operation(connection, result, reply).await
            }
            Self::Write(write, reply) => {
                let result = database::write(connection, *write).await;
                crate::finish_operation(connection, result, reply).await
            }
        }
    }
}

fn unavailable() -> StorageError {
    StorageError::new(StorageErrorCode::Unavailable)
}

impl Repository {
    async fn read_management(&self, read: Read) -> Result<Snapshot, StorageError> {
        self.request(|reply| Operation::Auth(Command::Read(read, reply)))
            .await
    }

    async fn write_management(&self, write: Write) -> Result<(), StorageError> {
        self.request(|reply| Operation::Auth(Command::Write(Box::new(write), reply)))
            .await
    }

    pub async fn management_setup_open(&self) -> Result<bool, StorageError> {
        match self.read_management(Read::Setup).await? {
            Snapshot::Setup(open) => Ok(open),
            _ => Err(unavailable()),
        }
    }

    pub async fn management_credential(
        &self,
        login: String,
    ) -> Result<Option<ManagementCredential>, StorageError> {
        match self.read_management(Read::Credential(login)).await? {
            Snapshot::Credential(credential) => Ok(credential),
            _ => Err(unavailable()),
        }
    }

    pub async fn management_invite_open(
        &self,
        login: String,
        digest: [u8; 32],
        now: i64,
    ) -> Result<bool, StorageError> {
        match self
            .read_management(Read::Invite(login, digest, now))
            .await?
        {
            Snapshot::Available(available) => Ok(available),
            _ => Err(unavailable()),
        }
    }

    pub async fn management_recovery_available(
        &self,
        user: UserId,
        digest: [u8; 32],
    ) -> Result<bool, StorageError> {
        match self.read_management(Read::Recovery(user, digest)).await? {
            Snapshot::Available(available) => Ok(available),
            _ => Err(unavailable()),
        }
    }

    pub async fn authorize_management(
        &self,
        proof: ManagementSessionProof,
        permission: ManagementPermission,
    ) -> Result<ManagementActor, StorageError> {
        match self
            .read_management(Read::Session(proof, permission))
            .await?
        {
            Snapshot::Actor(actor) => Ok(actor),
            _ => Err(unavailable()),
        }
    }

    /// The trusted caller verifies the installer claim before requesting the first-owner transaction.
    pub async fn bootstrap_management(
        &self,
        enrollment: ManagementEnrollment,
        now: i64,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Bootstrap(enrollment, now))
            .await
    }

    pub async fn invite_management(
        &self,
        actor: ManagementSessionProof,
        digest: [u8; 32],
        login: String,
        role: ManagementRole,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Invite {
            actor,
            digest,
            login,
            role,
        })
        .await
    }

    pub async fn accept_management_invite(
        &self,
        enrollment: ManagementEnrollment,
        invite: [u8; 32],
        now: i64,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Enroll(enrollment, invite, now))
            .await
    }

    pub async fn login_management(
        &self,
        credential: &ManagementCredential,
        step: i64,
        session: ManagementSession,
        now: i64,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Login {
            user: credential.user,
            expected_factor: credential.factor,
            step,
            session,
            now,
        })
        .await
    }

    pub async fn recover_management(
        &self,
        recovery: ManagementRecovery,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Recover(recovery)).await
    }

    pub async fn logout_management(
        &self,
        proof: ManagementSessionProof,
    ) -> Result<(), StorageError> {
        self.write_management(Write::Logout(proof)).await
    }

    pub async fn change_management_access(
        &self,
        actor: ManagementSessionProof,
        target: UserId,
        role: ManagementRole,
        enabled: bool,
    ) -> Result<(), StorageError> {
        self.write_management(Write::ChangeAccess {
            actor,
            target,
            role,
            enabled,
        })
        .await
    }
}
