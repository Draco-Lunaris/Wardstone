//! The API error vocabulary: one enum, one JSON body shape, and the two
//! conversion tables every handler's `?` flows through.
//!
//! The JSON body of every error is `{"error": {"code": ..., "message":
//! ...}}` — a single shape so the SPA's error handling is total. The
//! status mapping is the plan's:
//!
//! | variant | status |
//! |---|---|
//! | [`ApiError::BadRequest`] (and the `not_permitted_by_profile` case) | 400 |
//! | [`ApiError::Unauthorized`] | 401 |
//! | [`ApiError::UnauthorizedMfa`] | 401 (code `mfa_required`) |
//! | [`ApiError::Forbidden`] | 403 |
//! | [`ApiError::NotFound`] | 404 |
//! | [`ApiError::Conflict`] | 409 |
//! | [`ApiError::RateLimited`] | 429 |
//! | [`ApiError::Internal`] | 500 |
//!
//! Two conversion tables feed `impl<E> From<E> for ApiError`:
//!
//! - [`from_core_error`] — the `CoreError` mapping: `Database`/`Migration`
//!   → 500, `Duplicate` → 409, `Forbidden` → 403, and `Config` → **500**
//!   (a corrupt stored profile is a server-side data problem, not a client
//!   error).
//! - `From<AuthError>` — a SEPARATE conversion, because `AuthError` lives
//!   in `ws-auth` and can never be produced by a function whose parameter
//!   is a `CoreError`. The auth flows map credential problems to 401,
//!   capability/account problems to 403, and rate limiting to 429.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;

use ws_auth::error::AuthError;
use ws_ca::error::CaError;
use ws_core::error::CoreError;

/// The error type of the REST surface.
#[derive(Debug, Error)]
pub enum ApiError {
    /// A malformed request (validation failure). `code` is the machine
    /// code in the JSON body — usually `bad_request`, but specific
    /// validation outcomes carry their own code (a rejected SAN is 400
    /// with code `not_permitted_by_profile`: a name the profile does not
    /// permit is distinct from `Forbidden` 403, which means "you may not
    /// do this at all").
    #[error("{message}")]
    BadRequest {
        /// Machine code in the JSON body.
        code: &'static str,
        /// Human-readable message.
        message: String,
    },
    /// Authentication failed (401).
    #[error("{0}")]
    Unauthorized(String),
    /// Authentication NEEDS a multi-factor code (401) — its own variant
    /// so the body code is `mfa_required`, not `unauthorized`, and the
    /// SPA can route the user to the MFA prompt instead of the generic
    /// login-failure path.
    #[error("{0}")]
    UnauthorizedMfa(String),
    /// Authorization failed: the actor may not do this at all (403).
    #[error("{0}")]
    Forbidden(String),
    /// The requested resource does not exist — or belongs to another
    /// tenant, which MUST be indistinguishable (404).
    #[error("{0}")]
    NotFound(String),
    /// The request conflicts with existing state (409).
    #[error("{0}")]
    Conflict(String),
    /// Too many requests (429).
    #[error("{0}")]
    RateLimited(String),
    /// Every server-side key-generation permit is taken (503, code
    /// `keygen_busy`, with a `Retry-After`): large-RSA generation is
    /// seconds of CPU, so the number running at once is bounded and a
    /// request past the bound is refused instead of queued.
    #[error("{0}")]
    KeygenBusy(String),
    /// An internal failure the client cannot fix (500). The message is
    /// static and never carries credentials.
    #[error("{0}")]
    Internal(String),
}

/// The JSON body shape of every error response.
#[derive(Serialize)]
struct ApiErrorBody {
    error: ApiErrorMessage,
}

/// The `error` object of the body.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
struct ApiErrorMessage {
    code: &'static str,
    message: String,
}

impl ApiError {
    /// A plain bad request (code `bad_request`).
    pub fn bad_request(message: impl Into<String>) -> Self {
        ApiError::BadRequest {
            code: "bad_request",
            message: message.into(),
        }
    }

    /// A name the profile does not permit: 400 with the code
    /// `not_permitted_by_profile` — distinct from 403, which means "you
    /// may not do this at all". The message is either the specific
    /// constraint name (for actors who may read the profile) or the
    /// generic policy refusal (for everyone else); it NEVER dumps the
    /// permitted set.
    pub fn not_permitted_by_profile(message: impl Into<String>) -> Self {
        ApiError::BadRequest {
            code: "not_permitted_by_profile",
            message: message.into(),
        }
    }

    /// A policy-engine verdict as a result: a refusal is 400 carrying the
    /// engine's stable code and reason; anything else is `Ok`.
    pub fn from_verdict(verdict: ws_core::policy::Verdict) -> Result<(), ApiError> {
        match verdict {
            ws_core::policy::Verdict::Refused(refusal) => Err(ApiError::BadRequest {
                code: refusal.code,
                message: refusal.reason,
            }),
            _ => Ok(()),
        }
    }

    /// The machine code this error renders in its JSON body.
    fn code(&self) -> &'static str {
        match self {
            ApiError::BadRequest { code, .. } => code,
            ApiError::Unauthorized(_) => "unauthorized",
            ApiError::UnauthorizedMfa(_) => "mfa_required",
            ApiError::Forbidden(_) => "forbidden",
            ApiError::NotFound(_) => "not_found",
            ApiError::Conflict(_) => "conflict",
            ApiError::RateLimited(_) => "rate_limited",
            ApiError::KeygenBusy(_) => "keygen_busy",
            ApiError::Internal(_) => "internal",
        }
    }

    /// The HTTP status this error renders.
    fn status(&self) -> StatusCode {
        match self {
            ApiError::BadRequest { .. } => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ApiError::UnauthorizedMfa(_) => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden(_) => StatusCode::FORBIDDEN,
            ApiError::NotFound(_) => StatusCode::NOT_FOUND,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            ApiError::KeygenBusy(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// The error's human-readable message (the `Display` text).
    fn message(&self) -> String {
        match self {
            ApiError::BadRequest { message, .. } => message.clone(),
            ApiError::Unauthorized(m)
            | ApiError::UnauthorizedMfa(m)
            | ApiError::Forbidden(m)
            | ApiError::NotFound(m)
            | ApiError::Conflict(m)
            | ApiError::RateLimited(m)
            | ApiError::KeygenBusy(m)
            | ApiError::Internal(m) => m.clone(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        let body = ApiErrorBody {
            error: ApiErrorMessage {
                code: self.code(),
                message: self.message(),
            },
        };
        let mut response = (status, Json(body)).into_response();
        if matches!(self, ApiError::KeygenBusy(_)) {
            response.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("5"),
            );
        }
        response
    }
}

/// The `CoreError` → `ApiError` mapping table (the plan's):
///
/// - `Database` → 500, `Migration` → 500;
/// - `Duplicate` → `Conflict` 409;
/// - `Forbidden` → `Forbidden` 403 (a missing capability is
///   authorization, not authentication);
/// - `Config` → **500**: a corrupt stored profile is a server-side data
///   problem, not a client error;
/// - `Crypto` → 500.
impl From<CoreError> for ApiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Database(e) => ApiError::Internal(format!("database error: {e}")),
            CoreError::Migration { expected, found } => ApiError::Internal(format!(
                "migration count mismatch: expected {expected}, found {found}"
            )),
            CoreError::Duplicate => ApiError::Conflict("the resource already exists".to_string()),
            CoreError::Forbidden => ApiError::Forbidden("missing required capability".to_string()),
            CoreError::Config(message) => ApiError::Internal(format!("config error: {message}")),
            CoreError::Crypto(message) => ApiError::Internal(format!("crypto error: {message}")),
        }
    }
}

/// The `AuthError` → `ApiError` mapping — a SEPARATE conversion, because
/// `AuthError` lives in `ws-auth` and cannot be produced by a function
/// taking a `CoreError`. Exhaustive over the frozen twelve variants:
///
/// - `Forbidden` → 403 (authorization, not authentication);
/// - `BadCredentials` / `TokenInvalid` / `TokenExpired` → 401;
/// - `MfaRequired` → 401 as [`ApiError::UnauthorizedMfa`] (body code
///   `mfa_required` — a structured signal, not the generic failure);
/// - `MfaInvalid` → 401;
/// - `AccountLocked` / `AccountDisabled` → 403;
/// - `RateLimited` → 429;
/// - `NotFound` → 404;
/// - `Config` / `Crypto` → 500.
impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Forbidden => ApiError::Forbidden("missing required capability".to_string()),
            AuthError::BadCredentials => ApiError::Unauthorized("invalid credentials".to_string()),
            AuthError::TokenInvalid => ApiError::Unauthorized("token is invalid".to_string()),
            AuthError::TokenExpired => ApiError::Unauthorized("token has expired".to_string()),
            AuthError::MfaRequired => {
                ApiError::UnauthorizedMfa("multi-factor authentication required".to_string())
            }
            AuthError::MfaInvalid => {
                ApiError::Unauthorized("invalid multi-factor code".to_string())
            }
            AuthError::AccountLocked => ApiError::Forbidden("account is locked".to_string()),
            AuthError::AccountDisabled => ApiError::Forbidden("account is disabled".to_string()),
            AuthError::RateLimited => ApiError::RateLimited("rate limit exceeded".to_string()),
            AuthError::NotFound => ApiError::NotFound("not found".to_string()),
            AuthError::Config(message) => ApiError::Internal(format!("config error: {message}")),
            AuthError::Crypto(message) => ApiError::Internal(format!("crypto error: {message}")),
        }
    }
}

/// The `CaError` → `ApiError` mapping: malformed CSR input or an
/// unsupported key is the CLIENT's error (400); everything else — keystore
/// damage, rcgen failure, a missing envelope — is server-side (500).
impl From<CaError> for ApiError {
    fn from(err: CaError) -> Self {
        match err {
            CaError::X509(message) => ApiError::bad_request(message),
            CaError::UnsupportedKeyType(message) => ApiError::bad_request(message),
            // The policy engine's refusal: 400 carrying the engine's own
            // stable code (`rsa_below_floor`, `broken_signature_algorithm`,
            // ...) so a client can branch on it.
            CaError::PolicyRefused { code, reason } => ApiError::BadRequest {
                code,
                message: reason,
            },
            other => ApiError::Internal(format!("certificate authority error: {other}")),
        }
    }
}

/// A raw sqlx error (transaction begin/commit outside the repos' typed
/// surface) is a database failure: 500.
impl From<sqlx::Error> for ApiError {
    fn from(err: sqlx::Error) -> Self {
        ApiError::Internal(format!("database error: {err}"))
    }
}

/// The `CoreError` mapping table as a free function (the plan names it
/// `from_core_error`); the `From` impl above is the same mapping and the
/// `?` operator uses it.
pub fn from_core_error(err: CoreError) -> ApiError {
    ApiError::from(err)
}
