use super::{
    FRESH_SECONDS, IDLE_SECONDS, ManagementActor, ManagementCredential, ManagementEnrollment,
    ManagementPermission, ManagementRecovery, ManagementRole, ManagementSession,
    ManagementSessionProof, Read, SESSION_SECONDS, Snapshot, Write,
};
use crate::{StorageError, StorageErrorCode as Code, error::database, secrets};
use droutex_common::{SecretRefId, UserId};
use droutex_security::SecretPurpose;
use sqlx::{Connection, Row, SqliteConnection, sqlite::SqliteRow};

const INVITE_SECONDS: i64 = 30 * 60;

pub(super) async fn read(db: &mut SqliteConnection, read: Read) -> Result<Snapshot, StorageError> {
    match read {
        Read::Setup => {
            let open = sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM management_setup)")
                .fetch_one(db)
                .await
                .map_err(database)?;
            Ok(Snapshot::Setup(open))
        }
        Read::Credential(login) => credential(db, &login).await.map(Snapshot::Credential),
        Read::Invite(login, digest, now) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM management_invites WHERE digest=? AND login=? AND issued_at>? AND issued_at<=?
             AND issued_by IN (SELECT id FROM management_users WHERE enabled=1 AND role='owner'))"
        )
        .bind(digest.as_slice()).bind(login).bind(now.saturating_sub(INVITE_SECONDS)).bind(now)
        .fetch_one(db).await.map(Snapshot::Available).map_err(database),
        Read::Recovery(user, digest) => sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM management_recovery WHERE user_id=? AND digest=?)"
        )
        .bind(user.as_bytes().as_slice()).bind(digest.as_slice())
        .fetch_one(db).await.map(Snapshot::Available).map_err(database),
        Read::Session(proof, permission) => {
            let mut tx = db.begin().await.map_err(database)?;
            let actor = authorize(&mut tx, &proof, permission).await?;
            tx.commit().await.map_err(database)?;
            Ok(Snapshot::Actor(actor))
        }
    }
}

pub(super) async fn write(db: &mut SqliteConnection, write: Write) -> Result<(), StorageError> {
    let mut tx = db.begin().await.map_err(database)?;
    match write {
        Write::Bootstrap(enrollment, now) => bootstrap(&mut tx, enrollment, now).await?,
        Write::Invite {
            actor,
            digest,
            login,
            role,
        } => {
            invite(&mut tx, &actor, &digest, &login, role).await?;
        }
        Write::Enroll(enrollment, digest, now) => enroll(&mut tx, enrollment, &digest, now).await?,
        Write::Login {
            user,
            expected_factor,
            step,
            session,
            now,
        } => {
            login(&mut tx, user, expected_factor, step, session, now).await?;
        }
        Write::Recover(recovery) => recover(&mut tx, recovery).await?,
        Write::Logout(proof) => logout(&mut tx, &proof).await?,
        Write::ChangeAccess {
            actor,
            target,
            role,
            enabled,
        } => {
            change_access(&mut tx, &actor, target, role, enabled).await?;
        }
    }
    tx.commit().await.map_err(database)
}

async fn credential(
    db: &mut SqliteConnection,
    login: &str,
) -> Result<Option<ManagementCredential>, StorageError> {
    let row = sqlx::query(
        "SELECT id, factor_ref, password_hash FROM management_users WHERE login=? AND enabled=1",
    )
    .bind(login)
    .fetch_optional(db)
    .await
    .map_err(database)?;
    row.map(|row| {
        let factor = SecretRefId::from_bytes(id_bytes(&row, "factor_ref")?)
            .map_err(|_| error(Code::CorruptData))?;
        Ok(ManagementCredential {
            user: user_id(&row, "id")?,
            password_hash: row.try_get("password_hash").map_err(database)?,
            factor,
        })
    })
    .transpose()
}

async fn bootstrap(
    db: &mut SqliteConnection,
    enrollment: ManagementEnrollment,
    now: i64,
) -> Result<(), StorageError> {
    let inserted =
        sqlx::query("INSERT INTO management_setup VALUES (1, ?) ON CONFLICT(singleton) DO NOTHING")
            .bind(now)
            .execute(&mut *db)
            .await
            .map_err(database)?;
    if inserted.rows_affected() != 1 {
        return Err(error(Code::ManagementSetupClosed));
    }
    let id = enrollment.id;
    insert_user(db, enrollment, ManagementRole::Owner).await?;
    audit(db, "bootstrap", id, id, now).await
}

async fn insert_user(
    db: &mut SqliteConnection,
    enrollment: ManagementEnrollment,
    role: ManagementRole,
) -> Result<(), StorageError> {
    if enrollment.factor.context().purpose != SecretPurpose::AdministratorTotp {
        return Err(error(Code::InvalidSecret));
    }
    let reference = enrollment.factor.context().reference;
    secrets::insert(db, enrollment.factor).await?;
    let inserted = sqlx::query(
        "INSERT INTO management_users (id, login, role, enabled, password_hash, factor_ref, last_totp_step)
         SELECT ?, ?, ?, 1, ?, ?, ? WHERE (SELECT count(*) FROM management_users) < 256"
    )
    .bind(enrollment.id.as_bytes().as_slice())
    .bind(enrollment.login)
    .bind(role.as_str())
    .bind(enrollment.password_hash)
    .bind(reference.as_bytes().as_slice())
    .bind(enrollment.step)
    .execute(&mut *db)
    .await
    .map_err(database)?;
    if inserted.rows_affected() != 1 {
        return Err(error(Code::Conflict));
    }
    insert_codes(db, enrollment.id, enrollment.recovery).await
}

async fn insert_codes(
    db: &mut SqliteConnection,
    user: UserId,
    codes: [[u8; 32]; super::RECOVERY_CODE_COUNT],
) -> Result<(), StorageError> {
    for digest in codes {
        sqlx::query("INSERT INTO management_recovery (user_id, digest) VALUES (?, ?)")
            .bind(user.as_bytes().as_slice())
            .bind(digest.as_slice())
            .execute(&mut *db)
            .await
            .map_err(database)?;
    }
    Ok(())
}

async fn invite(
    db: &mut SqliteConnection,
    proof: &ManagementSessionProof,
    digest: &[u8; 32],
    login: &str,
    role: ManagementRole,
) -> Result<(), StorageError> {
    let actor = authorize(db, proof, ManagementPermission::ManageAccess).await?;
    sqlx::query("DELETE FROM management_invites WHERE issued_at <= ?")
        .bind(proof.now.saturating_sub(INVITE_SECONDS))
        .execute(&mut *db)
        .await
        .map_err(database)?;
    let result = sqlx::query(
        "INSERT INTO management_invites (digest, login, role, issued_by, issued_at)
         SELECT ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM management_invites) < 256
         AND NOT EXISTS (SELECT 1 FROM management_users WHERE login=?)",
    )
    .bind(digest.as_slice())
    .bind(login)
    .bind(role.as_str())
    .bind(actor.user.as_bytes().as_slice())
    .bind(proof.now)
    .bind(login)
    .execute(&mut *db)
    .await
    .map_err(database)?;
    if result.rows_affected() != 1 {
        return Err(error(Code::Conflict));
    }
    audit(db, "invite", actor.user, actor.user, proof.now).await
}

async fn enroll(
    db: &mut SqliteConnection,
    enrollment: ManagementEnrollment,
    digest: &[u8; 32],
    now: i64,
) -> Result<(), StorageError> {
    let row = sqlx::query(
        "DELETE FROM management_invites WHERE digest=? AND login=? AND issued_at>? AND issued_at<=?
         AND issued_by IN (SELECT id FROM management_users WHERE enabled=1 AND role='owner')
         RETURNING role, issued_by",
    )
    .bind(digest.as_slice())
    .bind(&enrollment.login)
    .bind(now.saturating_sub(INVITE_SECONDS))
    .bind(now)
    .fetch_optional(&mut *db)
    .await
    .map_err(database)?
    .ok_or_else(denied)?;
    let owner = user_id(&row, "issued_by")?;
    let role = ManagementRole::from_database(row.try_get("role").map_err(database)?)?;
    let target = enrollment.id;
    insert_user(db, enrollment, role).await?;
    audit(db, "enroll", owner, target, now).await
}

async fn login(
    db: &mut SqliteConnection,
    user: UserId,
    expected_factor: SecretRefId,
    step: i64,
    session: ManagementSession,
    now: i64,
) -> Result<(), StorageError> {
    // Atomically consume the TOTP step. Concurrent requests and older steps lose.
    let consumed = sqlx::query(
        "UPDATE management_users SET last_totp_step=? WHERE id=? AND enabled=1 AND factor_ref=? AND last_totp_step<?"
    )
    .bind(step)
    .bind(user.as_bytes().as_slice())
    .bind(expected_factor.as_bytes().as_slice())
    .bind(step)
    .execute(&mut *db)
    .await
    .map_err(database)?;
    if consumed.rows_affected() != 1 {
        return Err(denied());
    }
    sqlx::query("DELETE FROM management_sessions WHERE instance<>? OR created_at<=? OR seen_at<=?")
        .bind(session.instance.as_slice())
        .bind(session.session_time.saturating_sub(SESSION_SECONDS))
        .bind(session.session_time.saturating_sub(IDLE_SECONDS))
        .execute(&mut *db)
        .await
        .map_err(database)?;
    // Keep at most eight live sessions. The oldest session yields to a new login.
    sqlx::query(
        "DELETE FROM management_sessions WHERE digest IN
         (SELECT digest FROM management_sessions WHERE user_id=? ORDER BY created_at DESC, digest LIMIT -1 OFFSET 7)"
    )
    .bind(user.as_bytes().as_slice())
    .execute(&mut *db)
    .await
    .map_err(database)?;
    sqlx::query(
        "INSERT INTO management_sessions (digest, user_id, instance, csrf_digest, created_at, seen_at)
         VALUES (?, ?, ?, ?, ?, ?)"
    )
    .bind(session.digest.as_slice())
    .bind(user.as_bytes().as_slice())
    .bind(session.instance.as_slice())
    .bind(session.csrf_digest.as_slice())
    .bind(session.session_time)
    .bind(session.session_time)
    .execute(&mut *db)
    .await
    .map_err(database)?;
    audit(db, "login", user, user, now).await
}

async fn authorize(
    db: &mut SqliteConnection,
    proof: &ManagementSessionProof,
    permission: ManagementPermission,
) -> Result<ManagementActor, StorageError> {
    let row = sqlx::query(
        "SELECT u.id, u.role, s.created_at FROM management_sessions s
         JOIN management_users u ON u.id=s.user_id
         WHERE s.digest=? AND s.instance=? AND u.enabled=1
           AND s.created_at>? AND s.seen_at>? AND s.seen_at<=?
           AND (? IS NULL OR s.csrf_digest=?)",
    )
    .bind(proof.digest.as_slice())
    .bind(proof.instance.as_slice())
    .bind(proof.session_time.saturating_sub(SESSION_SECONDS))
    .bind(proof.session_time.saturating_sub(IDLE_SECONDS))
    .bind(proof.session_time)
    .bind(proof.csrf_digest.as_ref().map(<[u8; 32]>::as_slice))
    .bind(proof.csrf_digest.as_ref().map(<[u8; 32]>::as_slice))
    .fetch_optional(&mut *db)
    .await
    .map_err(database)?
    .ok_or_else(denied)?;
    let role = ManagementRole::from_database(row.try_get("role").map_err(database)?)?;
    let created: i64 = row.try_get("created_at").map_err(database)?;
    let mutation = matches!(
        permission,
        ManagementPermission::RunApprovedDiagnostic
            | ManagementPermission::EditPolicy
            | ManagementPermission::PublishPolicy
            | ManagementPermission::ManageAccess
    );
    if !role.allows(permission)
        || (mutation && proof.csrf_digest.is_none())
        || (permission == ManagementPermission::ManageAccess
            && created <= proof.session_time.saturating_sub(FRESH_SECONDS))
    {
        return Err(denied());
    }
    sqlx::query("UPDATE management_sessions SET seen_at=? WHERE digest=?")
        .bind(proof.session_time)
        .bind(proof.digest.as_slice())
        .execute(db)
        .await
        .map_err(database)?;
    Ok(ManagementActor {
        user: user_id(&row, "id")?,
        role,
    })
}

async fn logout(
    db: &mut SqliteConnection,
    proof: &ManagementSessionProof,
) -> Result<(), StorageError> {
    if proof.csrf_digest.is_none() {
        return Err(denied());
    }
    let actor = authorize(db, proof, ManagementPermission::ViewRedacted).await?;
    sqlx::query("DELETE FROM management_sessions WHERE digest=?")
        .bind(proof.digest.as_slice())
        .execute(&mut *db)
        .await
        .map_err(database)?;
    audit(db, "logout", actor.user, actor.user, proof.now).await
}

async fn recover(
    db: &mut SqliteConnection,
    recovery: ManagementRecovery,
) -> Result<(), StorageError> {
    if recovery.factor.context().purpose != SecretPurpose::AdministratorTotp {
        return Err(error(Code::InvalidSecret));
    }
    let reference = recovery.factor.context().reference;
    let user = recovery.user.as_bytes().as_slice();
    let consumed = sqlx::query("DELETE FROM management_recovery WHERE user_id=? AND digest=?")
        .bind(user)
        .bind(recovery.consumed_code.as_slice())
        .execute(&mut *db)
        .await
        .map_err(database)?;
    if consumed.rows_affected() != 1 {
        return Err(denied());
    }
    secrets::insert(db, recovery.factor).await?;
    let updated = sqlx::query(
        "UPDATE management_users SET factor_ref=?, last_totp_step=? WHERE id=? AND enabled=1 AND factor_ref=?"
    )
    .bind(reference.as_bytes().as_slice())
    .bind(recovery.step)
    .bind(user)
    .bind(recovery.expected_factor.as_bytes().as_slice())
    .execute(&mut *db)
    .await
    .map_err(database)?;
    if updated.rows_affected() != 1 {
        return Err(denied());
    }
    sqlx::query("DELETE FROM management_recovery WHERE user_id=?")
        .bind(user)
        .execute(&mut *db)
        .await
        .map_err(database)?;
    insert_codes(db, recovery.user, recovery.recovery).await?;
    revoke(db, recovery.user).await?;
    sqlx::query("DELETE FROM encrypted_secrets WHERE id=?")
        .bind(recovery.expected_factor.as_bytes().as_slice())
        .execute(&mut *db)
        .await
        .map_err(database)?;
    audit(db, "recover", recovery.user, recovery.user, recovery.now).await
}

async fn change_access(
    db: &mut SqliteConnection,
    proof: &ManagementSessionProof,
    target: UserId,
    role: ManagementRole,
    enabled: bool,
) -> Result<(), StorageError> {
    let actor = authorize(db, proof, ManagementPermission::ManageAccess).await?;
    if role != ManagementRole::Owner || !enabled {
        let last_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM management_users WHERE id=? AND role='owner' AND enabled=1)
             AND (SELECT count(*) FROM management_users WHERE role='owner' AND enabled=1)=1"
        )
        .bind(target.as_bytes().as_slice())
        .fetch_one(&mut *db)
        .await
        .map_err(database)?;
        if last_owner {
            return Err(error(Code::ManagementLastOwner));
        }
    }
    let updated = sqlx::query("UPDATE management_users SET role=?, enabled=? WHERE id=?")
        .bind(role.as_str())
        .bind(enabled)
        .bind(target.as_bytes().as_slice())
        .execute(&mut *db)
        .await
        .map_err(database)?;
    if updated.rows_affected() != 1 {
        return Err(error(Code::Conflict));
    }
    revoke(db, target).await?;
    audit(db, "access_change", actor.user, target, proof.now).await
}

async fn revoke(db: &mut SqliteConnection, user: UserId) -> Result<(), StorageError> {
    sqlx::query("DELETE FROM management_sessions WHERE user_id=?")
        .bind(user.as_bytes().as_slice())
        .execute(&mut *db)
        .await
        .map_err(database)?;
    sqlx::query("DELETE FROM management_invites WHERE issued_by=?")
        .bind(user.as_bytes().as_slice())
        .execute(db)
        .await
        .map_err(database)?;
    Ok(())
}

async fn audit(
    db: &mut SqliteConnection,
    action: &str,
    actor: UserId,
    target: UserId,
    now: i64,
) -> Result<(), StorageError> {
    sqlx::query("INSERT INTO management_audit (action, actor, target, at) VALUES (?, ?, ?, ?)")
        .bind(action)
        .bind(actor.as_bytes().as_slice())
        .bind(target.as_bytes().as_slice())
        .bind(now)
        .execute(db)
        .await
        .map_err(database)?;
    Ok(())
}

fn id_bytes(row: &SqliteRow, column: &str) -> Result<[u8; 16], StorageError> {
    row.try_get::<&[u8], _>(column)
        .map_err(database)?
        .try_into()
        .map_err(|_| error(Code::CorruptData))
}

fn user_id(row: &SqliteRow, column: &str) -> Result<UserId, StorageError> {
    UserId::from_bytes(id_bytes(row, column)?).map_err(|_| error(Code::CorruptData))
}

fn error(code: Code) -> StorageError {
    StorageError::new(code)
}

fn denied() -> StorageError {
    error(Code::ManagementDenied)
}
