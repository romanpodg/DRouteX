use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request},
};
use droutex_security::Keyring;
use droutex_storage::Storage;
use serde_json::{Value, json};
use std::{path::PathBuf, sync::LazyLock};
use totp_rs::Totp;
use tower::ServiceExt;

const AUTHORITY: &str = "localhost:8443";
const ORIGIN: &str = "https://localhost:8443";
const PASSWORD: &str = "qualification passphrase";
const NOW: i64 = 2_000_000_010;
static CONTRACT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!(
        "../../../../../api/openapi/fixtures/management-auth.json"
    ))
    .unwrap()
});

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};
        let unique = crypto::new_token().unwrap().0;
        let dir = std::env::temp_dir().join(format!("droutex-auth-{unique}"));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn keyring() -> Keyring {
    let mut bytes = b"RTKEY\0\0\x01\x01".to_vec();
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[2; 32]);
    Keyring::from_owned_bytes(bytes).unwrap()
}

fn clock() -> Result<i64, Failure> {
    Ok(NOW)
}

fn app(storage: &Storage, claim: [u8; 32]) -> Router {
    let mut auth = Auth::new(storage.repository(), keyring(), Some(claim)).unwrap();
    auth.clock = clock;
    router(
        auth,
        HeaderValue::from_static(ORIGIN),
        HeaderValue::from_static(AUTHORITY),
    )
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

async fn post(
    app: &Router,
    path: &str,
    body: Value,
    origin: Option<&str>,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> Reply {
    let path = format!("/api/v1/auth/{path}");
    let mut request = Request::post(&path)
        .header(header::HOST, AUTHORITY)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(origin) = origin {
        request = request.header(header::ORIGIN, origin);
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(csrf) = csrf {
        request = request.header(CSRF_HEADER, csrf);
    }
    let body = if body.is_null() {
        Body::empty()
    } else {
        Body::from(body.to_string())
    };
    let reply = exchange(app, request.body(body).unwrap()).await;
    if reply.status.is_success() {
        let expected = &CONTRACT["operations"][path.as_str()];
        assert_eq!(expected["success"], reply.status.as_u16(), "{path}");
        assert_eq!(
            expected["response"].is_null(),
            reply.body.is_null(),
            "{path}"
        );
    }
    reply
}

async fn exchange(app: &Router, request: Request<Body>) -> Reply {
    let response = app.clone().oneshot(request).await.unwrap();
    let (meta, data) = response.into_parts();
    let bytes = to_bytes(data, 4096).await.unwrap();
    let result = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    assert_eq!(meta.headers[header::CACHE_CONTROL], "no-store");
    Reply {
        status: meta.status,
        headers: meta.headers,
        body: result,
    }
}

#[tokio::test]
async fn openapi_routes_use_private_guards_and_typed_routing_errors() {
    let directory = Directory::new();
    let storage = Storage::open(directory.0.clone()).await.unwrap();
    let app = app(&storage, [0; 32]);
    for (path, operation) in CONTRACT["operations"].as_object().unwrap() {
        let denied = exchange(&app, Request::post(path).body(Body::empty()).unwrap()).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(denied.body, json!({"code": "access_denied"}));

        let wrong_method = exchange(
            &app,
            Request::get(path)
                .header(header::HOST, AUTHORITY)
                .header(header::ORIGIN, ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            wrong_method.status,
            StatusCode::METHOD_NOT_ALLOWED,
            "{path}"
        );
        assert_eq!(wrong_method.headers[header::ALLOW], Method::POST.as_str());
        assert_eq!(wrong_method.body, json!({"code": "method_not_allowed"}));

        if !operation["request"].is_null() {
            let path = path.strip_prefix("/api/v1/auth/").unwrap();
            let missing_body = call(&app, path, Value::Null).await;
            assert_eq!(missing_body.status, StatusCode::BAD_REQUEST, "{path}");
            assert_eq!(missing_body.body, json!({"code": "invalid_request"}));
        }

        if operation["session"] == true {
            let body = match path.as_str() {
                "/api/v1/auth/access/invite" => json!({"login": "next", "role": "admin"}),
                "/api/v1/auth/access/change" => json!({
                    "user_id": "10000000-0000-4000-8000-000000000001", "role": "operator", "enabled": true
                }),
                _ => Value::Null,
            };
            let path = path.strip_prefix("/api/v1/auth/").unwrap();
            let missing_session = call(&app, path, body).await;
            assert_eq!(missing_session.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(missing_session.body, json!({"code": "access_denied"}));
        }
    }
    let missing = exchange(
        &app,
        Request::post("/api/v1/unknown")
            .header(header::HOST, AUTHORITY)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body, json!({"code": "not_found"}));
    let head = exchange(
        &app,
        Request::head("/api/v1/auth/login")
            .header(header::HOST, AUTHORITY)
            .header(header::ORIGIN, ORIGIN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(head.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(head.headers[header::ALLOW], Method::POST.as_str());
    assert!(head.body.is_null());
}

#[tokio::test]
async fn json_limit_accepts_boundary_and_redacts_rejections() {
    let directory = Directory::new();
    let storage = Storage::open(directory.0.clone()).await.unwrap();
    let claim = crypto::new_token().unwrap();
    let app = app(&storage, claim.1);
    let body = json!({"login": "owner", "claim": claim.0}).to_string();
    for (input, content_type) in [
        (format!("{body:4097}"), "application/json"),
        (format!("{body} rejected-marker"), "application/json"),
        (body.clone(), "text/plain"),
    ] {
        let response = setup_request(&app, input, content_type).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.body, json!({"code": "invalid_request"}));
    }
    let exact = setup_request(&app, format!("{body:4096}"), "application/json").await;
    assert_eq!(exact.status, StatusCode::OK);
}

async fn setup_request(app: &Router, body: String, content_type: &str) -> Reply {
    exchange(
        app,
        Request::post("/api/v1/auth/setup/start")
            .header(header::HOST, AUTHORITY)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

async fn call(app: &Router, path: &str, body: Value) -> Reply {
    post(app, path, body, Some(ORIGIN), None, None).await
}

fn otp(ceremony: &Value, time: i64) -> String {
    let profile = ceremony["otpauth_uri"].as_str().unwrap();
    Totp::from_url(profile)
        .unwrap()
        .generate(time as u64)
        .to_string()
}

fn confirm(ceremony: &Value, password: Option<&str>) -> Value {
    json!({
        "enrollment_token": ceremony["enrollment_token"],
        "otp": otp(ceremony, NOW - 30),
        "password": password
    })
}

fn login_body(user: &str, ceremony: &Value) -> Value {
    json!({ "login": user, "password": PASSWORD, "otp": otp(ceremony, NOW) })
}

fn cookies(headers: &HeaderMap) -> (String, String) {
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| {
            assert!(value.is_sensitive());
            let serialized = value.to_str().unwrap();
            assert!(serialized.contains("Secure"));
            assert!(serialized.contains("SameSite=Strict"));
            assert!(serialized.contains("Path=/"));
            assert!(!serialized.contains("Domain="));
            serialized
        })
        .collect();
    assert_eq!(cookies.len(), 2);
    assert!(cookies[0].contains("HttpOnly"));
    assert!(!cookies[1].contains("HttpOnly"));
    let session = cookies[0].split(';').next().unwrap();
    let csrf = cookies[1]
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1;
    (session.to_owned(), csrf.to_owned())
}

async fn authenticated(app: &Router, path: &str, body: Value, session: &str, csrf: &str) -> Reply {
    post(app, path, body, Some(ORIGIN), Some(session), Some(csrf)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_bootstrap_and_durable_closed_setup() {
    let dir = Directory::new();
    let store = Storage::open(dir.0.join("data")).await.unwrap();
    let (claim, digest) = crypto::new_token().unwrap();
    let app = app(&store, digest);
    assert_eq!(
        call(
            &app,
            "setup/start",
            json!({"login": "first", "claim": "bad"})
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    let first = call(
        &app,
        "setup/start",
        json!({"login": "first", "claim": claim}),
    )
    .await;
    let second = call(
        &app,
        "setup/start",
        json!({"login": "second", "claim": claim}),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(second.status, StatusCode::OK);
    let (first_result, second_result) = tokio::join!(
        call(
            &app,
            "enrollment/finish",
            confirm(&first.body, Some(PASSWORD))
        ),
        call(
            &app,
            "enrollment/finish",
            confirm(&second.body, Some(PASSWORD))
        ),
    );
    let statuses = [first_result.status, second_result.status];
    assert!(
        statuses.contains(&StatusCode::NO_CONTENT),
        "setup statuses {statuses:?}"
    );
    assert!(
        statuses.contains(&StatusCode::CONFLICT),
        "setup statuses {statuses:?}"
    );
    let conflict = if first_result.status == StatusCode::CONFLICT {
        first_result
    } else {
        second_result
    };
    assert_eq!(conflict.body["code"], "setup_closed");
    drop(app);
    store.close().await.unwrap();

    let store = Storage::open(dir.0.join("data")).await.unwrap();
    assert!(!store.repository().management_setup_open().await.unwrap());
    let first_active = store
        .repository()
        .management_credential("first".into())
        .await
        .unwrap()
        .is_some();
    let second_active = store
        .repository()
        .management_credential("second".into())
        .await
        .unwrap()
        .is_some();
    assert_ne!(first_active, second_active);
    store.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mfa_session_csrf_recovery_and_owner_only_mutation() {
    let dir = Directory::new();
    let store = Storage::open(dir.0.join("data")).await.unwrap();
    let (claim, digest) = crypto::new_token().unwrap();
    let app = app(&store, digest);
    let owner = call(
        &app,
        "setup/start",
        json!({"login": "owner", "claim": claim}),
    )
    .await
    .body;
    assert_eq!(
        call(&app, "enrollment/finish", confirm(&owner, Some(PASSWORD)))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let attacker_cookie = format!("{SESSION}={}", crypto::new_token().unwrap().0);
    let wrong = json!({"login": "owner", "password": PASSWORD, "otp": "bad"});
    assert_eq!(
        call(&app, "login", wrong).await.status,
        StatusCode::FORBIDDEN
    );
    let login = post(
        &app,
        "login",
        login_body("owner", &owner),
        Some(ORIGIN),
        Some(&attacker_cookie),
        None,
    )
    .await;
    assert_eq!(login.status, StatusCode::NO_CONTENT);
    let (session, csrf) = cookies(&login.headers);
    assert_ne!(session, attacker_cookie);
    assert_eq!(
        authenticated(&app, "session", Value::Null, &attacker_cookie, &csrf)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "login", login_body("owner", &owner))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app,
            "session",
            Value::Null,
            None,
            Some(&session),
            Some(&csrf)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app,
            "session",
            Value::Null,
            Some("https://different.test"),
            Some(&session),
            Some(&csrf)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app,
            "session",
            Value::Null,
            Some(ORIGIN),
            Some(&session),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        authenticated(
            &app,
            "session",
            Value::Null,
            &session,
            &crypto::new_token().unwrap().0
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let owner_profile = authenticated(&app, "session", Value::Null, &session, &csrf).await;
    assert_eq!(owner_profile.body["role"], "owner");
    let owner_id = &owner_profile.body["user_id"];
    let result = authenticated(
        &app,
        "access/change",
        json!({"user_id": owner_id, "role": "admin", "enabled": true}),
        &session,
        &csrf,
    )
    .await;
    assert_eq!(result.status, StatusCode::CONFLICT);
    assert_eq!(result.body["code"], "last_owner");

    let grant = authenticated(
        &app,
        "access/invite",
        json!({"login": "operator", "role": "operator"}),
        &session,
        &csrf,
    )
    .await;
    assert_eq!(grant.status, StatusCode::OK);
    let operator = call(
        &app,
        "invitation/start",
        json!({"login": "operator", "invitation": grant.body["invitation"]}),
    )
    .await
    .body;
    assert_eq!(
        call(
            &app,
            "enrollment/finish",
            confirm(&operator, Some(PASSWORD))
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    let op = call(&app, "login", login_body("operator", &operator)).await;
    assert_eq!(op.status, StatusCode::NO_CONTENT);
    let (op_session, op_csrf) = cookies(&op.headers);
    assert_eq!(
        authenticated(
            &app,
            "access/invite",
            json!({"login":"extra","role":"owner"}),
            &op_session,
            &op_csrf
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    let start =
        json!({"login":"owner","password":PASSWORD,"recovery_code":owner["recovery_codes"][0]});
    let recovery = call(&app, "recovery/start", start.clone()).await;
    assert_eq!(recovery.status, StatusCode::OK);
    let recovered = call(&app, "enrollment/finish", confirm(&recovery.body, None)).await;
    assert_eq!(recovered.status, StatusCode::NO_CONTENT);
    assert!(recovered.headers.get(header::SET_COOKIE).is_none());
    assert_eq!(
        authenticated(&app, "session", Value::Null, &session, &csrf)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(&app, "recovery/start", start).await.status,
        StatusCode::FORBIDDEN
    );
    let owner_login = call(&app, "login", login_body("owner", &recovery.body)).await;
    assert_eq!(owner_login.status, StatusCode::NO_CONTENT);
    let (owner_session, owner_csrf) = cookies(&owner_login.headers);
    let operator_profile = authenticated(&app, "session", Value::Null, &op_session, &op_csrf).await;
    assert_eq!(operator_profile.status, StatusCode::OK);
    assert_eq!(
        authenticated(&app, "logout", Value::Null, &op_session, &op_csrf)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        authenticated(&app, "session", Value::Null, &op_session, &op_csrf)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let disabled = authenticated(
        &app,
        "access/change",
        json!({"user_id": operator_profile.body["user_id"], "role": "operator", "enabled": false}),
        &owner_session,
        &owner_csrf,
    )
    .await;
    assert_eq!(disabled.status, StatusCode::NO_CONTENT);
    store.close().await.unwrap();
}
