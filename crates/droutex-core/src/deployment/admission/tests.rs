use super::*;
use clock::{Clock, Reading};
use std::collections::BTreeSet;

#[test]
fn checkpoint_write_is_retryable_but_failure_is_unavailable() {
    let mut state = AdmissionState::new(None);
    state.checkpoint = Checkpoint::Writing;
    assert_eq!(
        state.interval_many(&[]).err().map(AdmissionError::code),
        Some(AdmissionCode::CheckpointRequired)
    );
    state.fail_checkpoint();
    assert_eq!(
        state.interval_many(&[]).err().map(AdmissionError::code),
        Some(AdmissionCode::Unavailable)
    );
}

fn fake_clock(wall: u64) -> Clock {
    let mut clock = Clock::new(None);
    clock.fake = Some(Reading {
        wall: Duration::from_secs(wall),
        elapsed: Duration::ZERO,
    });
    clock.reanchor(1).unwrap();
    clock
}

#[test]
fn clock_discontinuities_latch_and_repair_cannot_lower_durable_floor() {
    let mut clock = fake_clock(100);
    let interval = clock.sample().unwrap();
    assert_eq!(interval.lower, Duration::from_secs(98));
    assert_eq!(interval.upper, Duration::from_secs(102));
    assert_eq!(interval.floor().unwrap(), 105);
    clock.fake = Some(Reading {
        wall: Duration::from_secs(110),
        elapsed: Duration::from_secs(1),
    });
    assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
    clock.fake = Some(Reading {
        wall: Duration::from_secs(101),
        elapsed: Duration::from_secs(1),
    });
    assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
    assert_eq!(
        clock.reanchor(105).err().unwrap().code(),
        AdmissionCode::RestartWait
    );
    clock.fake = Some(Reading {
        wall: Duration::from_secs(107),
        elapsed: Duration::from_secs(7),
    });
    clock.reanchor(105).unwrap();
    assert!(clock.sample().is_ok());
}

#[test]
fn restart_wait_is_retryable_but_backward_and_monotonic_failure_are_not() {
    let mut clock = fake_clock(100);
    clock.reanchor(98).unwrap();
    clock.fake = Some(Reading {
        wall: Duration::from_secs(99),
        elapsed: Duration::ZERO,
    });
    assert_eq!(
        clock.sample().err().unwrap().code(),
        AdmissionCode::RestartWait
    );
    clock.fake = Some(Reading {
        wall: Duration::from_secs(101),
        elapsed: Duration::from_secs(1),
    });
    assert!(clock.sample().is_ok());
    clock.fake = Some(Reading {
        wall: Duration::from_secs(90),
        elapsed: Duration::from_secs(2),
    });
    assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
}

#[test]
fn global_and_gateway_concurrency_ceilings_are_independent_of_group_aliases() {
    use droutex_common::NetworkGroupId;
    let ids: BTreeSet<_> = (1..=32)
        .map(|n| {
            format!("10000000-0000-4000-8000-{n:012x}")
                .parse::<NetworkGroupId>()
                .unwrap()
        })
        .collect();
    let mut quotas = quota::Quotas::new();
    let first = *ids.first().unwrap();
    let credential = "10000000-0000-4000-8000-000000000033".parse().unwrap();
    let mut scopes = QuotaScopes {
        groups: ids,
        credentials: [credential].into(),
    };
    quotas.reconcile(&scopes, Duration::ZERO);
    let ids = &scopes.groups;
    for second in 1..=16 {
        for id in ids {
            for _ in 0..2 {
                quotas
                    .acquire(*id, Plane::Gateway, Duration::from_secs(second))
                    .unwrap();
            }
        }
    }
    assert_eq!(
        quotas
            .acquire(first, Plane::Gateway, Duration::from_secs(17))
            .unwrap_err()
            .code(),
        AdmissionCode::Quota
    );
    quotas.release(first, Plane::Gateway);
    assert!(
        quotas
            .acquire(first, Plane::Gateway, Duration::from_secs(17))
            .is_ok()
    );
    for id in ids.iter().take(7) {
        for _ in 0..64 {
            quotas
                .acquire(*id, Plane::Dns, Duration::from_secs(17))
                .unwrap();
        }
    }
    for _ in 0..64 {
        quotas
            .acquire_credential(credential, Duration::from_secs(17))
            .unwrap();
    }
    assert_eq!(
        quotas
            .acquire(*ids.last().unwrap(), Plane::Dns, Duration::from_secs(17))
            .unwrap_err()
            .code(),
        AdmissionCode::Quota
    );

    let replacement = "10000000-0000-4000-8000-000000000034".parse().unwrap();
    scopes.credentials = [replacement].into();
    quotas.reconcile(&scopes, Duration::from_secs(17));
    assert_eq!(
        quotas
            .acquire_credential(replacement, Duration::from_secs(18))
            .unwrap_err()
            .code(),
        AdmissionCode::Quota
    );
    quotas.release_credential(credential);
    quotas
        .acquire_credential(replacement, Duration::from_secs(18))
        .unwrap();
}

#[test]
fn clock_rejects_epoch_boundaries_and_regressing_monotonic_time() {
    for wall in [0, droutex_config::MAX_GRANT_TIMESTAMP] {
        let mut clock = Clock::new(None);
        clock.fake_start(wall);
        assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
    }
    let mut clock = fake_clock(100);
    clock.fake = Some(Reading {
        wall: Duration::from_secs(101),
        elapsed: Duration::from_secs(1),
    });
    clock.reanchor(1).unwrap();
    clock.fake = Some(Reading {
        wall: Duration::from_secs(100),
        elapsed: Duration::ZERO,
    });
    assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
}

#[test]
fn gateway_group_concurrency_and_counter_inventory_keep_their_own_limits() {
    let group = "10000000-0000-4000-8000-000000000001".parse().unwrap();
    let mut quotas = quota::Quotas::new();
    quotas.reconcile(
        &QuotaScopes {
            groups: [group].into(),
            ..QuotaScopes::default()
        },
        Duration::ZERO,
    );
    for _ in 0..40 {
        quotas
            .acquire(group, Plane::Gateway, Duration::from_secs(2))
            .unwrap();
    }
    for _ in 0..20 {
        quotas
            .acquire(group, Plane::Gateway, Duration::from_secs(3))
            .unwrap();
    }
    for _ in 0..4 {
        quotas
            .acquire(group, Plane::Gateway, Duration::from_secs(4))
            .unwrap();
    }
    assert_eq!(
        quotas
            .acquire(group, Plane::Gateway, Duration::from_secs(4))
            .unwrap_err()
            .code(),
        AdmissionCode::Quota
    );
    let ids: BTreeSet<_> = (1..=10000)
        .map(|n| format!("10000000-0000-4000-8000-{n:012x}").parse().unwrap())
        .collect();
    let mut scopes = QuotaScopes {
        groups: ids,
        ..QuotaScopes::default()
    };
    assert!(quotas.preflight(&scopes).is_ok());
    scopes
        .groups
        .insert("10000000-0000-4000-8000-00000000ffff".parse().unwrap());
    assert_eq!(
        quotas.preflight(&scopes).unwrap_err().code(),
        AdmissionCode::Quota
    );
}

#[test]
fn every_monotonic_sample_and_repair_preserve_observed_upper_time() {
    let mut clock = fake_clock(100);
    clock.fake = Some(Reading {
        wall: Duration::from_secs(112),
        elapsed: Duration::from_secs(10),
    });
    assert_eq!(clock.sample().unwrap().upper, Duration::from_secs(114));
    clock.fake = Some(Reading {
        wall: Duration::from_secs(111),
        elapsed: Duration::from_secs(11),
    });
    assert_eq!(clock.sample().unwrap().upper, Duration::from_secs(114));
    assert_eq!(
        clock.reanchor(1).unwrap_err().code(),
        AdmissionCode::RestartWait
    );
    clock.fake = Some(Reading {
        wall: Duration::from_secs(116),
        elapsed: Duration::from_secs(12),
    });
    clock.reanchor(1).unwrap();
    assert_eq!(clock.sample().unwrap().upper, Duration::from_secs(118));
    // This is above the anchor but below the most recent successful reading.
    clock.fake = Some(Reading {
        wall: Duration::from_secs(118),
        elapsed: Duration::from_secs(14),
    });
    clock.sample().unwrap();
    clock.fake = Some(Reading {
        wall: Duration::from_secs(117),
        elapsed: Duration::from_secs(13),
    });
    assert_eq!(clock.sample().err().unwrap().code(), AdmissionCode::Clock);
    assert_eq!(clock.reanchor(1).unwrap_err().code(), AdmissionCode::Clock);
}
