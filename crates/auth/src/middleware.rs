use async_trait::async_trait;
use http::HeaderMap;

use crate::jwt::{verify_jwt, Claims};
use crate::token::hash_token;

/// Implemented by the caller (which owns DB access) to resolve a hashed
/// personal access token into the `Claims` of the user it belongs to.
#[async_trait]
pub trait TokenLookup: Send + Sync {
    async fn lookup(&self, token_hash: &str) -> Option<Claims>;
}

/// Extract an authenticated user's claims from request headers.
///
/// Supports two schemes in the `Authorization` header:
/// - `Bearer <jwt>` — verified against `jwt_secret`.
/// - `token <pat>` — hashed and resolved via `token_lookup`, if provided.
pub async fn extract_user_from_headers(
    headers: &HeaderMap,
    jwt_secret: &str,
    token_lookup: Option<&dyn TokenLookup>,
) -> Option<Claims> {
    let auth_header = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;

    if let Some(jwt) = auth_header.strip_prefix("Bearer ") {
        return verify_jwt(jwt.trim(), jwt_secret).ok();
    }

    if let Some(pat) = auth_header.strip_prefix("token ") {
        let lookup = token_lookup?;
        let hash = hash_token(pat.trim());
        return lookup.lookup(&hash).await;
    }

    None
}

/// Mot de passe d'un en-tête `Authorization: Basic` (le nom d'utilisateur est ignoré). Les clients git ne
/// savent envoyer que ce schéma ; le mot de passe attendu est un jeton d'accès personnel.
///
/// Volontairement séparé de [`extract_user_from_headers`] : un navigateur renvoie de lui-même les
/// identifiants Basic, ils ne doivent donc pas ouvrir l'API GraphQL.
pub fn basic_password(headers: &HeaderMap) -> Option<String> {
    use base64::Engine;
    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded.trim()).ok()?;
    let (_, password) = std::str::from_utf8(&decoded).ok()?.split_once(':')?;
    Some(password.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_password_keeps_everything_after_first_colon() {
        let mut headers = HeaderMap::new();
        assert_eq!(basic_password(&headers), None);
        headers.insert(AUTHORIZATION, "Basic Z2l0OmE6Yg==".parse().unwrap()); // git:a:b
        assert_eq!(basic_password(&headers).as_deref(), Some("a:b"));
        headers.insert(AUTHORIZATION, "Basic ???".parse().unwrap());
        assert_eq!(basic_password(&headers), None);
    }

    use crate::jwt::{create_jwt, ClaimsInput};
    use http::header::AUTHORIZATION;
    use uuid::Uuid;

    struct NoopLookup;

    #[async_trait]
    impl TokenLookup for NoopLookup {
        async fn lookup(&self, _token_hash: &str) -> Option<Claims> {
            None
        }
    }

    #[tokio::test]
    async fn extracts_from_bearer_jwt() {
        let input = ClaimsInput {
            sub: Uuid::new_v4(),
            username: "alice".to_string(),
            is_admin: false,
        };
        let token = create_jwt(input.clone(), "secret", 1).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {token}").parse().unwrap());

        let claims = extract_user_from_headers(&headers, "secret", None)
            .await
            .expect("should extract claims");
        assert_eq!(claims.sub, input.sub);
    }

    #[tokio::test]
    async fn returns_none_without_header() {
        let headers = HeaderMap::new();
        assert!(extract_user_from_headers(&headers, "secret", None)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn pat_without_lookup_returns_none() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "token sometoken".parse().unwrap());
        assert!(extract_user_from_headers(&headers, "secret", None)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn pat_with_lookup_that_finds_nothing_returns_none() {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, "token sometoken".parse().unwrap());
        let lookup = NoopLookup;
        assert!(
            extract_user_from_headers(&headers, "secret", Some(&lookup))
                .await
                .is_none()
        );
    }
}
