use super::*;
use crate::{
    ManagementEnrollment, ManagementPermission, ManagementRole, ManagementSession,
    ManagementSessionProof, RECOVERY_CODE_COUNT,
};
use droutex_security::{SecretBytes, SecretContext, SecretPurpose};

const NOW: i64 = 10_000;

fn enrollment(who: usize, login: &str) -> ManagementEnrollment {
    let factor = crate::tests::secrets::keys(1, &[(1, 7)])
        .seal(
            SecretContext {
                reference: typed(who + 100),
                purpose: SecretPurpose::AdministratorTotp,
            },
            SecretBytes::from_owned_bytes(vec![5; 20]).unwrap(),
        )
        .unwrap();
    let recovery: [[u8; 32]; RECOVERY_CODE_COUNT] = std::array::from_fn(|index| [index as u8; 32]);
    ManagementEnrollment {
        id: typed(who),
        login: login.into(),
        password_hash: "test verifier".into(),
        factor,
        step: 99,
        recovery,
    }
}

async fn session(repository: &Repository, login: &str, digest: u8) {
    let credential = repository
        .management_credential(login.into())
        .await
        .unwrap()
        .unwrap();
    repository
        .login_management(
            &credential,
            100,
            ManagementSession {
                digest: [digest; 32],
                csrf_digest: [9; 32],
                instance: [7; 32],
                session_time: NOW,
            },
            NOW,
        )
        .await
        .unwrap();
}

fn proof(digest: u8, now: i64) -> ManagementSessionProof {
    ManagementSessionProof {
        digest: [digest; 32],
        csrf_digest: Some([9; 32]),
        instance: [7; 32],
        now,
        session_time: now,
    }
}

#[test]
fn management_permissions_expiry_and_concurrent_owner_changes() {
    let dir = Directory::new();
    run(async {
        let storage = Storage::open(dir.data()).await.unwrap();
        let db = storage.repository();
        db.bootstrap_management(enrollment(1, "first"), NOW)
            .await
            .unwrap();
        session(&db, "first", 1).await;
        for (number, role, login) in [
            (2, ManagementRole::Owner, "second"),
            (3, ManagementRole::Admin, "admin"),
            (4, ManagementRole::Operator, "operator"),
        ] {
            let code = [number as u8; 32];
            db.invite_management(proof(1, NOW), code, login.into(), role)
                .await
                .unwrap();
            db.accept_management_invite(enrollment(number, login), code, NOW)
                .await
                .unwrap();
            session(&db, login, number as u8).await;
        }

        assert!(
            db.authorize_management(proof(3, NOW), ManagementPermission::PublishPolicy)
                .await
                .is_ok()
        );
        assert_eq!(
            db.authorize_management(proof(3, NOW), ManagementPermission::ManageAccess)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );
        assert!(
            db.authorize_management(proof(4, NOW), ManagementPermission::RunApprovedDiagnostic)
                .await
                .is_ok()
        );
        assert_eq!(
            db.authorize_management(proof(4, NOW), ManagementPermission::EditPolicy)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );
        let rolled_back_step_up = ManagementSessionProof {
            now: NOW - 60,
            ..proof(1, NOW + 300)
        };
        assert_eq!(
            db.authorize_management(rolled_back_step_up, ManagementPermission::ManageAccess)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );

        let (first, second) = tokio::join!(
            db.change_management_access(proof(1, NOW), typed(2), ManagementRole::Admin, false),
            db.change_management_access(proof(2, NOW), typed(1), ManagementRole::Admin, false),
        );
        assert_ne!(first.is_ok(), second.is_ok());
        let surviving = if first.is_ok() { 1 } else { 2 };
        assert_eq!(
            db.change_management_access(
                proof(surviving, NOW),
                typed(usize::from(surviving)),
                ManagementRole::Owner,
                false
            )
            .await
            .unwrap_err()
            .code(),
            StorageErrorCode::ManagementLastOwner
        );

        let no_other_instance = ManagementSessionProof {
            instance: [6; 32],
            ..proof(4, NOW)
        };
        assert_eq!(
            db.authorize_management(no_other_instance, ManagementPermission::ViewRedacted)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );
        let mut clock = NOW + 899;
        while clock < NOW + 28_800 {
            assert!(
                db.authorize_management(proof(3, clock), ManagementPermission::ViewRedacted)
                    .await
                    .is_ok()
            );
            clock += 899;
        }
        assert_eq!(
            db.authorize_management(proof(3, NOW + 28_800), ManagementPermission::ViewRedacted)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );
        let rolled_back_idle = ManagementSessionProof {
            now: NOW - 60,
            ..proof(4, NOW + 900)
        };
        assert_eq!(
            db.authorize_management(rolled_back_idle, ManagementPermission::ViewRedacted)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::ManagementDenied
        );
        storage.close().await.unwrap();
    });
}

#[test]
fn failed_owner_transaction_rolls_back_the_setup_marker_and_secret() {
    let dir = Directory::new();
    run(async {
        let storage = Storage::open(dir.data()).await.unwrap();
        let db = storage.repository();
        let mut malformed = enrollment(1, "first");
        malformed.recovery[1] = malformed.recovery[0];
        let reference = malformed.factor.context().reference;
        assert_eq!(
            db.bootstrap_management(malformed, NOW)
                .await
                .unwrap_err()
                .code(),
            StorageErrorCode::Conflict
        );
        assert!(db.management_setup_open().await.unwrap());
        assert!(db.load_secret(reference).await.unwrap().is_none());
        assert!(
            db.management_credential("first".into())
                .await
                .unwrap()
                .is_none()
        );
        db.bootstrap_management(enrollment(2, "second"), NOW)
            .await
            .unwrap();
        storage.close().await.unwrap();
    });
}
