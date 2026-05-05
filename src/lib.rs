//! Axum extractor that validates a `Authorization: Bearer <jwt>` header into
//! `merk_auth::Claims`. Returns 401 on missing/invalid; 403 on suspended.
//!
//! The extractor needs a way to get the JWT signing secret out of the app
//! state. Implement `JwtSecret` on your state type and the extractor lights
//! up automatically.

use aide::operation::OperationInput;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use thiserror::Error;

pub use merk_auth::Claims;

/// State trait — implement on your app state to expose the JWT signing
/// secret to the extractor.
pub trait JwtSecret {
    fn jwt_secret(&self) -> &str;
}

#[derive(Debug, Error)]
pub enum AuthRejection {
    #[error("missing or malformed Authorization header")]
    MissingHeader,
    #[error("invalid token")]
    InvalidToken,
    #[error("user is suspended")]
    Suspended,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        let status = match self {
            Self::MissingHeader | Self::InvalidToken => StatusCode::UNAUTHORIZED,
            Self::Suspended => StatusCode::FORBIDDEN,
        };
        (status, self.to_string()).into_response()
    }
}

/// Axum extractor wrapping `Claims`. Newtyped so `Claims` itself stays a
/// pure data type without axum coupling.
pub struct BearerAuth(pub Claims);

impl OperationInput for BearerAuth {}

impl<S> FromRequestParts<S> for BearerAuth
where
    S: JwtSecret + Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or(AuthRejection::MissingHeader)?;

        let claims = merk_auth::decode_jwt(token, state.jwt_secret())
            .map_err(|_| AuthRejection::InvalidToken)?;

        if claims.state != "active" {
            return Err(AuthRejection::Suspended);
        }
        Ok(Self(claims))
    }
}
