//! Shared wire conventions for the versioned management API.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

pub(crate) const MAX_JSON_BYTES: usize = 4096;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApiError {
    InvalidRequest,
    AccessDenied,
    NotFound,
    MethodNotAllowed,
    Conflict,
    SetupClosed,
    LastOwner,
    TryLater,
    Unavailable,
}

impl ApiError {
    fn status(self) -> StatusCode {
        match self {
            Self::InvalidRequest => StatusCode::BAD_REQUEST,
            Self::AccessDenied => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::Conflict | Self::SetupClosed | Self::LastOwner => StatusCode::CONFLICT,
            Self::TryLater => StatusCode::TOO_MANY_REQUESTS,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    code: ApiError,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status(), Json(ErrorBody { code: self })).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use serde_json::Value;

    #[tokio::test]
    async fn error_envelopes_match_the_versioned_contract() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../api/openapi/fixtures/management-auth.json"
        ))
        .unwrap();
        let mut expected = fixture["errors"].as_object().unwrap().clone();
        for error in [
            ApiError::InvalidRequest,
            ApiError::AccessDenied,
            ApiError::NotFound,
            ApiError::MethodNotAllowed,
            ApiError::Conflict,
            ApiError::SetupClosed,
            ApiError::LastOwner,
            ApiError::TryLater,
            ApiError::Unavailable,
        ] {
            let (response, body) = error.into_response().into_parts();
            let bytes = to_bytes(body, 128).await.unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value.as_object().unwrap().len(), 1);
            let code = value["code"].as_str().unwrap();
            assert_eq!(expected.remove(code), Some(response.status.as_u16().into()));
        }
        assert!(expected.is_empty());
    }
}
