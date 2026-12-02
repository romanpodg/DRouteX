use super::{Auth, Failure, SetupCeremony, crypto};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use droutex_storage::{
    ManagementPermission, ManagementRole, ManagementSession, ManagementSessionProof,
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

const SESSION: &str = "__Host-droutex-session";
const CSRF: &str = "__Host-droutex-csrf";
const CSRF_HEADER: HeaderName = HeaderName::from_static("x-droutex-csrf");

#[derive(Clone)]
struct Web {
    auth: Arc<Auth>,
    origin: HeaderValue,
    authority: HeaderValue,
}

pub(crate) fn router(auth: Auth, origin: HeaderValue, authority: HeaderValue) -> Router {
    let web = Web {
        auth: Arc::new(auth),
        origin,
        authority,
    };
    Router::new()
        .route("/api/v1/auth/setup/start", post(start_setup))
        .route("/api/v1/auth/invitation/start", post(start_invitation))
        .route("/api/v1/auth/recovery/start", post(start_recovery))
        .route("/api/v1/auth/enrollment/finish", post(finish))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/session", post(session))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/access/invite", post(invite))
        .route("/api/v1/auth/access/change", post(change))
        .layer(DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn_with_state(web.clone(), private_request))
        .with_state(web)
}

async fn private_request(State(web): State<Web>, request: Request, next: Next) -> Response {
    let mut response = if single(request.headers(), header::HOST) != Some(&web.authority)
        || single(request.headers(), header::ORIGIN) != Some(&web.origin)
        || request
            .uri()
            .authority()
            .is_some_and(|authority| authority.as_str().as_bytes() != web.authority.as_bytes())
    {
        Failure::Denied.into_response()
    } else {
        match tokio::time::timeout(Duration::from_secs(10), next.run(request)).await {
            Ok(response) => response,
            Err(_) => Failure::Unavailable.into_response(),
        }
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

fn single(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    login: String,
    claim: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    login: String,
    invitation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    login: String,
    password: String,
    recovery_code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    enrollment_token: String,
    otp: String,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    login: String,
    password: String,
    otp: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewInvite {
    login: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessChange {
    user_id: String,
    role: String,
    enabled: bool,
}

#[derive(Serialize)]
struct InvitationCode {
    invitation: String,
}

#[derive(Serialize)]
struct Session {
    user_id: String,
    role: &'static str,
}

async fn start_setup(
    State(web): State<Web>,
    json: Result<Json<Claim>, JsonRejection>,
) -> Result<Json<SetupCeremony>, Failure> {
    let Claim { login, claim } = body(json)?;
    Ok(Json(
        web.auth.bootstrap(login, &Zeroizing::new(claim)).await?,
    ))
}

async fn start_invitation(
    State(web): State<Web>,
    json: Result<Json<Invitation>, JsonRejection>,
) -> Result<Json<SetupCeremony>, Failure> {
    let Invitation { login, invitation } = body(json)?;
    Ok(Json(
        web.auth
            .invite_enrollment(login, &Zeroizing::new(invitation))
            .await?,
    ))
}

async fn start_recovery(
    State(web): State<Web>,
    json: Result<Json<Recovery>, JsonRejection>,
) -> Result<Json<SetupCeremony>, Failure> {
    let Recovery {
        login,
        password,
        recovery_code,
    } = body(json)?;
    Ok(Json(
        web.auth
            .recovery(
                login,
                Zeroizing::new(password),
                &Zeroizing::new(recovery_code),
            )
            .await?,
    ))
}

async fn finish(
    State(web): State<Web>,
    json: Result<Json<Confirm>, JsonRejection>,
) -> Result<StatusCode, Failure> {
    let Confirm {
        enrollment_token,
        otp,
        password,
    } = body(json)?;
    web.auth
        .complete(
            &Zeroizing::new(enrollment_token),
            &Zeroizing::new(otp),
            password.map(Zeroizing::new),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login(
    State(web): State<Web>,
    json: Result<Json<Login>, JsonRejection>,
) -> Result<Response, Failure> {
    let Login {
        login,
        password,
        otp,
    } = body(json)?;
    let otp = Zeroizing::new(otp);
    let credential = web
        .auth
        .verify_password(&login, Zeroizing::new(password))
        .await?;
    let encrypted = web
        .auth
        .repository
        .load_secret(credential.factor)
        .await?
        .ok_or(Failure::Unavailable)?;
    let factor = crypto::decrypt_totp(&web.auth.keyring, credential.factor, &encrypted, &login)?;
    let now = (web.auth.clock)()?;
    let step = crypto::totp_step(&factor, &otp, now)?;
    let (token, digest) = crypto::new_token()?;
    let (csrf, csrf_digest) = crypto::new_token()?;
    web.auth
        .repository
        .login_management(
            &credential,
            step,
            ManagementSession {
                digest,
                csrf_digest,
                instance: web.auth.instance,
                session_time: web.auth.session_time()?,
            },
            now,
        )
        .await?;
    cookie_response(&Zeroizing::new(token), &Zeroizing::new(csrf), 28_800)
}

async fn session(State(web): State<Web>, headers: HeaderMap) -> Result<Json<Session>, Failure> {
    let actor = web
        .auth
        .repository
        .authorize_management(
            proof(&web.auth, &headers)?,
            ManagementPermission::ViewRedacted,
        )
        .await?;
    Ok(Json(Session {
        user_id: actor.user.to_string(),
        role: actor.role.as_str(),
    }))
}

async fn logout(State(web): State<Web>, headers: HeaderMap) -> Result<Response, Failure> {
    web.auth
        .repository
        .logout_management(proof(&web.auth, &headers)?)
        .await?;
    cookie_response("", "", 0)
}

async fn invite(
    State(web): State<Web>,
    headers: HeaderMap,
    json: Result<Json<NewInvite>, JsonRejection>,
) -> Result<Json<InvitationCode>, Failure> {
    let NewInvite { login, role } = body(json)?;
    let proof = proof(&web.auth, &headers)?;
    let role = parse_role(&role)?;
    super::validate_login(&login)?;
    let (invitation, digest) = crypto::new_token()?;
    web.auth
        .repository
        .invite_management(proof, digest, login, role)
        .await?;
    Ok(Json(InvitationCode { invitation }))
}

async fn change(
    State(web): State<Web>,
    headers: HeaderMap,
    json: Result<Json<AccessChange>, JsonRejection>,
) -> Result<StatusCode, Failure> {
    let AccessChange {
        user_id,
        role,
        enabled,
    } = body(json)?;
    let user = user_id.parse().map_err(|_| Failure::Invalid)?;
    web.auth
        .repository
        .change_management_access(
            proof(&web.auth, &headers)?,
            user,
            parse_role(&role)?,
            enabled,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn parse_role(role: &str) -> Result<ManagementRole, Failure> {
    match role {
        "owner" => Ok(ManagementRole::Owner),
        "admin" => Ok(ManagementRole::Admin),
        "operator" => Ok(ManagementRole::Operator),
        _ => Err(Failure::Invalid),
    }
}

fn proof(auth: &Auth, headers: &HeaderMap) -> Result<ManagementSessionProof, Failure> {
    let csrf = single(headers, CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or(Failure::Denied)?;
    Ok(ManagementSessionProof {
        digest: crypto::token_digest(cookie(headers, SESSION)?)?,
        csrf_digest: Some(crypto::token_digest(csrf)?),
        instance: auth.instance,
        now: (auth.clock)()?,
        session_time: auth.session_time()?,
    })
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Failure> {
    let mut token = None;
    for header in headers.get_all(header::COOKIE) {
        let header = header.to_str().map_err(|_| Failure::Denied)?;
        for cookie in header.split(';') {
            if let Some((key, value)) = cookie.trim().split_once('=')
                && key == name
                && token.replace(value).is_some()
            {
                return Err(Failure::Denied);
            }
        }
    }
    token.ok_or(Failure::Denied)
}

fn cookie_response(token: &str, csrf: &str, age: u32) -> Result<Response, Failure> {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let attributes = format!("Max-Age={age}; Path=/; Secure; SameSite=Strict");
    for cookie in [
        format!("{SESSION}={token}; {attributes}; HttpOnly"),
        format!("{CSRF}={csrf}; {attributes}"),
    ] {
        let mut value = HeaderValue::try_from(cookie).map_err(|_| Failure::Unavailable)?;
        value.set_sensitive(true);
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(response)
}

fn body<T>(json: Result<Json<T>, JsonRejection>) -> Result<T, Failure> {
    json.map(|Json(body)| body).map_err(|_| Failure::Invalid)
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Invalid => (StatusCode::BAD_REQUEST, "invalid_request"),
            Self::Denied => (StatusCode::FORBIDDEN, "access_denied"),
            Self::Throttled => (StatusCode::TOO_MANY_REQUESTS, "try_later"),
            Self::Conflict => (StatusCode::CONFLICT, "conflict"),
            Self::SetupClosed => (StatusCode::CONFLICT, "setup_closed"),
            Self::LastOwner => (StatusCode::CONFLICT, "last_owner"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        };
        (status, Json(ErrorBody { code })).into_response()
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests;
