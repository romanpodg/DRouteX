use super::*;
use droutex_common::{EndpointId, ListenerId, ProfileId, ResolverCredentialId, SecretRefId};
use droutex_config::{CompletePublication, snapshot::CredentialLink};
use droutex_security::{Keyring, ResolverCapability, SecretPurpose};
use serde_json::{Value, json};

fn text(n: usize) -> String {
    typed::<ListenerId>(n).to_string()
}

fn keyring(seed: u8) -> Keyring {
    let mut bytes = b"RTKEY\0\0\x01\x01".to_vec();
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[seed; 32]);
    Keyring::from_owned_bytes(bytes).unwrap()
}

fn documents() -> Value {
    json!({
        "schemaVersion": 2,
        "profiles": [
            {"id":text(10),"name":"First","defaultDnsAction":{"kind":"block"},"defaultTrafficAction":{"kind":"deny"}},
            {"id":text(11),"name":"Second","defaultDnsAction":{"kind":"block"},"defaultTrafficAction":{"kind":"deny"}}
        ],
        "listeners": [
            {"id":text(20),"name":"DoH","enabled":true,"bind":"127.0.0.1:8443","transport":"doh"},
            {"id":text(21),"name":"DoT","enabled":true,"bind":"127.0.0.1:8853","transport":"dot"}
        ],
        "endpoints": [
            {"id":text(30),"name":"First","enabled":true,"profile":text(10),"access":[
                {"transport":"doh","listener":text(20),"credentials":[text(40)]}
            ]},
            {"id":text(31),"name":"Second","enabled":true,"profile":text(11),"access":[
                {"transport":"doh","listener":text(20),"credentials":[text(41)]},
                {"transport":"dot","listener":text(21),"credentials":[text(41)]}
            ]}
        ],
        "resolverCredentials": [
            {"id":text(40),"endpoint":text(30),"state":"active"},
            {"id":text(41),"endpoint":text(31),"state":"active"}
        ]
    })
}

fn activate(
    deployment: &Deployment,
    keyring: &Keyring,
    document: &Value,
    capabilities: &[&ResolverCapability],
    sequence: u64,
) {
    let configuration = parse_configuration(
        &serde_json::to_vec(document).unwrap(),
        InputFormat::Json,
        &ReferenceCatalog::default(),
    )
    .unwrap();
    let mut links = Vec::new();
    let mut records = Vec::new();
    for (offset, capability) in capabilities.iter().enumerate() {
        let reference: SecretRefId = typed(50 + offset);
        let credential: ResolverCredentialId = typed(40 + offset);
        let encrypted = capability.verifier().seal(keyring, reference).unwrap();
        links.push(CredentialLink {
            credential,
            reference,
        });
        records.push((
            SnapshotResource::Secret {
                reference,
                purpose: SecretPurpose::ResolverVerifier,
            },
            encrypted.as_bytes().to_vec(),
        ));
    }
    let artifacts = Artifacts::new(records).unwrap();
    let snapshot = CompletePublication::new(configuration, links, &artifacts.data(), &[])
        .unwrap()
        .encode(
            SnapshotMetadata {
                node: typed(1),
                snapshot: typed(2),
                source: typed(3),
                sequence: SnapshotSequence::new(sequence).unwrap(),
            },
            &signer(false).0,
        )
        .unwrap();
    deployment
        .activate(snapshot, artifacts, &Cancellation::default())
        .unwrap();
}

fn listeners() -> (SecureDnsListener, SecureDnsListener) {
    (
        SecureDnsListener {
            id: typed(20),
            transport: SecureDnsTransport::Doh,
            local: "127.0.0.1:8443".parse().unwrap(),
        },
        SecureDnsListener {
            id: typed(21),
            transport: SecureDnsTransport::Dot,
            local: "127.0.0.1:8853".parse().unwrap(),
        },
    )
}

#[test]
fn capabilities_select_current_signed_profile_and_scope() {
    let deployment = Deployment::in_memory(typed(1), trust(false));
    admission_tests::start(&deployment, 1000);
    let keyring = keyring(2);
    let first = ResolverCapability::from_encoded(&[b'a'; 48]).unwrap();
    let second = ResolverCapability::from_encoded(&[b'b'; 48]).unwrap();
    let unknown = ResolverCapability::from_encoded(&[b'c'; 48]).unwrap();
    let replacement = ResolverCapability::from_encoded(&[b'd'; 48]).unwrap();
    let mut document = documents();
    activate(&deployment, &keyring, &document, &[&first, &second], 1);
    let index = deployment.secure_dns_index(&keyring).unwrap();
    assert_eq!(
        deployment
            .secure_dns_index(&self::keyring(7))
            .unwrap_err()
            .code(),
        AdmissionCode::Unavailable
    );
    let (doh, dot) = listeners();
    let first_scope = index.authenticate(&deployment, doh, &first).unwrap();
    let second_scope = index.authenticate(&deployment, doh, &second).unwrap();
    admission_tests::time(&deployment, 1001, 1);
    let first_query = first_scope.authorize_query().unwrap();
    let first_io = first_query.dns_io_check();
    assert_eq!(first_scope.credential(), typed::<ResolverCredentialId>(40));
    assert_eq!(first_scope.scope().endpoint, typed::<EndpointId>(30));
    assert_eq!(first_scope.scope().profile, typed::<ProfileId>(10));
    assert_eq!(second_scope.scope().profile, typed::<ProfileId>(11));
    assert_eq!(
        index
            .authenticate(&deployment, dot, &second)
            .unwrap()
            .scope(),
        second_scope.scope()
    );
    for (listener, capability) in [
        (dot, &first),
        (
            SecureDnsListener {
                transport: SecureDnsTransport::Dot,
                ..doh
            },
            &second,
        ),
        (
            SecureDnsListener {
                local: dot.local,
                ..doh
            },
            &second,
        ),
        (doh, &unknown),
    ] {
        assert_eq!(
            index
                .authenticate(&deployment, listener, capability)
                .unwrap_err()
                .code(),
            AdmissionCode::Scope
        );
    }

    let independent = Deployment::in_memory(typed(1), trust(false));
    admission_tests::start(&independent, 1000);
    activate(&independent, &keyring, &document, &[&first, &second], 1);
    assert_eq!(
        index
            .authenticate(&independent, doh, &first)
            .unwrap_err()
            .code(),
        AdmissionCode::Retired
    );

    document["resolverCredentials"][0]["state"] = json!("revoked");
    document["resolverCredentials"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":text(42),"endpoint":text(30),"state":"active"}));
    document["endpoints"][0]["access"][0]["credentials"] = json!([text(40), text(42)]);
    activate(
        &deployment,
        &keyring,
        &document,
        &[&first, &second, &replacement],
        2,
    );
    assert_eq!(
        index
            .authenticate(&deployment, doh, &first)
            .unwrap_err()
            .code(),
        AdmissionCode::Retired
    );
    assert_eq!(
        first_scope.verify_current().unwrap_err().code(),
        AdmissionCode::Retired
    );
    assert_eq!(
        first_io.verify_current().unwrap_err().code(),
        AdmissionCode::Retired
    );
    assert_eq!(
        first_scope.authorize_query().unwrap_err().code(),
        AdmissionCode::Retired
    );
    let current = deployment.secure_dns_index(&keyring).unwrap();
    assert_eq!(current.metadata().sequence.get(), 2);
    assert_eq!(
        current
            .authenticate(&deployment, doh, &first)
            .unwrap_err()
            .code(),
        AdmissionCode::Scope
    );
    assert_eq!(
        current
            .authenticate(&deployment, doh, &second)
            .unwrap()
            .scope(),
        second_scope.scope()
    );
    let replacement_scope = current
        .authenticate(&deployment, doh, &replacement)
        .unwrap();
    assert_eq!(
        replacement_scope.credential(),
        typed::<ResolverCredentialId>(42)
    );
    assert_eq!(replacement_scope.scope(), first_scope.scope());
}

#[test]
fn secure_requests_share_quota_across_transports_and_invalidate_io_on_drop() {
    let deployment = Deployment::in_memory(typed(1), trust(false));
    admission_tests::start(&deployment, 1000);
    let keyring = keyring(2);
    let first = ResolverCapability::from_encoded(&[b'a'; 48]).unwrap();
    let second = ResolverCapability::from_encoded(&[b'b'; 48]).unwrap();
    activate(&deployment, &keyring, &documents(), &[&first, &second], 1);
    admission_tests::time(&deployment, 1001, 1);
    let index = deployment.secure_dns_index(&keyring).unwrap();
    let (doh, dot) = listeners();
    let first_doh = index.authenticate(&deployment, doh, &first).unwrap();
    let second_doh = index.authenticate(&deployment, doh, &second).unwrap();
    let second_dot = index.authenticate(&deployment, dot, &second).unwrap();

    let mut held = (0..64)
        .map(|_| second_doh.authorize_query().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        second_dot.authorize_query().unwrap_err().code(),
        AdmissionCode::Quota
    );
    assert!(first_doh.authorize_query().is_ok());

    let completed = held.pop().unwrap();
    assert_eq!(completed.scope(), second_dot.scope());
    assert_eq!(completed.credential(), second_dot.credential());
    assert_eq!(completed.listener(), doh);
    let io = completed.dns_io_check();
    io.verify_current().unwrap();
    drop(completed);
    assert_eq!(
        io.verify_current().unwrap_err().code(),
        AdmissionCode::Retired
    );

    let dot_query = second_dot.authorize_query().unwrap();
    assert_eq!(dot_query.listener(), dot);
    drop(dot_query);
    for _ in 0..35 {
        assert!(second_dot.authorize_query().is_ok());
    }
    assert_eq!(
        second_dot.authorize_query().unwrap_err().code(),
        AdmissionCode::Quota
    );
}

#[test]
fn duplicate_verifier_is_rejected_even_when_one_credential_is_revoked() {
    let keyring = keyring(2);
    let shared = ResolverCapability::from_encoded(&[b'a'; 48]).unwrap();
    for first_state in ["active", "revoked"] {
        let deployment = Deployment::in_memory(typed(1), trust(false));
        admission_tests::start(&deployment, 1000);
        let mut document = documents();
        document["resolverCredentials"][0]["state"] = json!(first_state);
        document["endpoints"][0]["enabled"] = json!(first_state == "active");
        activate(&deployment, &keyring, &document, &[&shared, &shared], 1);
        assert_eq!(
            deployment.secure_dns_index(&keyring).unwrap_err().code(),
            AdmissionCode::Scope,
            "first credential is {first_state}"
        );
    }
}
