//! API error type: every handler returns `Result<T, ApiError>` and every
//! error response has the contract shape `{"error": "<code>", "message": "..."}`.
//!
//! Codes are stable machine-readable strings the frontend switches on
//! (e.g. `totp_required`); messages are human-readable and never contain
//! internals. Internal errors are logged with detail server-side and
//! reported to the client as a generic `internal` error.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// Convenience alias used across all handlers.
pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Debug)]
pub enum ApiError {
    /// 400 — malformed or invalid input.
    BadRequest(String),
    /// 401 — missing/expired session or bad credentials.
    Unauthorized,
    /// 401 — credentials OK but a TOTP code is required and was not sent.
    TotpRequired,
    /// 401 — TOTP code was sent but did not verify.
    TotpInvalid,
    /// 403 — authenticated but not allowed (incl. CSRF failures).
    Forbidden(String),
    /// 403 — registration is disabled on this instance.
    RegistrationDisabled,
    /// 404 — resource does not exist *or is not visible to the caller*.
    /// Ownership failures deliberately return 404, not 403, so node/share
    /// IDs cannot be probed for existence.
    NotFound,
    /// 409 — state conflict (duplicate username, duplicate node id, …).
    Conflict(String),
    /// 413 — chunk/body larger than the accepted maximum.
    PayloadTooLarge(String),
    /// 413 — upload would exceed the user's storage quota.
    QuotaExceeded,
    /// 429 — rate limit hit.
    TooManyRequests,
    /// 500 — unexpected failure; detail is logged, never sent.
    Internal(anyhow::Error),
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        ApiError::BadRequest(message.into())
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        ApiError::Forbidden(message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        ApiError::Conflict(message.into())
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        ApiError::PayloadTooLarge(message.into())
    }

    pub fn internal(error: impl Into<anyhow::Error>) -> Self {
        ApiError::Internal(error.into())
    }

    /// HTTP status for this error.
    pub fn status(&self) -> StatusCode {
        match self {
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized | ApiError::TotpRequired | ApiError::TotpInvalid => {
                StatusCode::UNAUTHORIZED
            }
            ApiError::Forbidden(_) | ApiError::RegistrationDisabled => StatusCode::FORBIDDEN,
            ApiError::NotFound => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::PayloadTooLarge(_) | ApiError::QuotaExceeded => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            ApiError::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Stable machine-readable error code for the `error` JSON field.
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest(_) => "bad_request",
            ApiError::Unauthorized => "unauthorized",
            ApiError::TotpRequired => "totp_required",
            ApiError::TotpInvalid => "totp_invalid",
            ApiError::Forbidden(_) => "forbidden",
            ApiError::RegistrationDisabled => "registration_disabled",
            ApiError::NotFound => "not_found",
            ApiError::Conflict(_) => "conflict",
            ApiError::PayloadTooLarge(_) => "payload_too_large",
            ApiError::QuotaExceeded => "quota_exceeded",
            ApiError::TooManyRequests => "rate_limited",
            ApiError::Internal(_) => "internal",
        }
    }

    /// Human-readable message safe to show to the client.
    pub fn message(&self) -> String {
        match self {
            ApiError::BadRequest(m)
            | ApiError::Forbidden(m)
            | ApiError::Conflict(m)
            | ApiError::PayloadTooLarge(m) => m.clone(),
            ApiError::Unauthorized => "authentication required or credentials invalid".into(),
            ApiError::TotpRequired => "a two-factor code is required".into(),
            ApiError::TotpInvalid => "the two-factor code is invalid".into(),
            ApiError::RegistrationDisabled => "registration is disabled on this server".into(),
            ApiError::NotFound => "not found".into(),
            ApiError::QuotaExceeded => "storage quota exceeded".into(),
            ApiError::TooManyRequests => "too many requests, slow down".into(),
            ApiError::Internal(_) => "internal server error".into(),
        }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
    message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let ApiError::Internal(err) = &self {
            // Detail stays in server logs; bodies/keys are never logged.
            tracing::error!(error = %format!("{err:#}"), "internal API error");
        }
        let body = ErrorBody {
            error: self.code(),
            message: self.message(),
        };
        (self.status(), Json(body)).into_response()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for ApiError {}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        ApiError::Internal(err)
    }
}

impl From<std::io::Error> for ApiError {
    fn from(err: std::io::Error) -> Self {
        ApiError::Internal(err.into())
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(err: rusqlite::Error) -> Self {
        // Map uniqueness violations to 409 so handlers that rely on the
        // DB constraint (username, node id) get the contract response
        // without string-matching SQLite messages themselves.
        // Extended codes: 1555 = CONSTRAINT_PRIMARYKEY, 2067 = CONSTRAINT_UNIQUE.
        if let rusqlite::Error::SqliteFailure(ref ffi, _) = err {
            if ffi.extended_code == 1555 || ffi.extended_code == 2067 {
                return ApiError::Conflict("resource already exists".into());
            }
        }
        ApiError::Internal(err.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_statuses_match_contract() {
        assert_eq!(ApiError::TotpRequired.code(), "totp_required");
        assert_eq!(ApiError::TotpRequired.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(ApiError::TotpInvalid.code(), "totp_invalid");
        assert_eq!(ApiError::NotFound.status(), StatusCode::NOT_FOUND);
        assert_eq!(ApiError::QuotaExceeded.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(ApiError::TooManyRequests.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            ApiError::RegistrationDisabled.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn internal_errors_do_not_leak_detail() {
        let err = ApiError::internal(anyhow::anyhow!("db file /secret/path corrupted"));
        assert_eq!(err.code(), "internal");
        assert!(!err.message().contains("/secret/path"));
    }
}
