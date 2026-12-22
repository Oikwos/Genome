use crate::error::{GitCoreError, Result};

/// Validate that a string is a safe "slug" usable as a single path component:
/// non-empty, no path separators, no leading dot, no `..`, and restricted to
/// a conservative character set. This prevents path traversal when building
/// filesystem paths from user-supplied owner/repo names.
pub fn validate_slug(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    if value == "." || value == ".." {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    if value.starts_with('.') {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    if value.contains("..") {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    if value.contains('/') || value.contains('\\') {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    let valid = value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if !valid {
        return Err(GitCoreError::InvalidSlug(value.to_string()));
    }
    Ok(())
}

/// Transport d'une URL de miroir acceptée par [`parse_mirror_url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorTransport {
    Http,
    /// Se connecte avec la clé SSH du serveur, pas avec celle de l'utilisateur.
    Ssh,
}

/// Valide l'URL d'un miroir avant de la donner à `git fetch`. Seuls les transports réseau connus passent :
/// un chemin local, `file://`, un assistant `transport::adresse` ou une valeur commençant par `-` ferait lire
/// à git autre chose qu'un dépôt distant.
pub fn parse_mirror_url(url: &str) -> Result<MirrorTransport> {
    let host_ok = |host: &str| !host.is_empty() && !host.starts_with(['-', '/']);
    if !url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        if let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")) {
            if host_ok(rest) {
                return Ok(MirrorTransport::Http);
            }
        } else if let Some(rest) = url.strip_prefix("ssh://") {
            if host_ok(rest) {
                return Ok(MirrorTransport::Ssh);
            }
        } else if let Some((user_host, path)) = url.split_once(':') {
            // Forme `git@hote:chemin`.
            if let Some((user, host)) = user_host.split_once('@') {
                if host_ok(user) && host_ok(host) && !user_host.contains('/') && !path.is_empty() && !path.starts_with(':') {
                    return Ok(MirrorTransport::Ssh);
                }
            }
        }
    }
    Err(GitCoreError::InvalidMirrorUrl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_url_accepts_network_transports_only() {
        assert_eq!(parse_mirror_url("https://github.com/a/b.git").unwrap(), MirrorTransport::Http);
        assert_eq!(parse_mirror_url("ssh://git@github.com/a/b.git").unwrap(), MirrorTransport::Ssh);
        assert_eq!(parse_mirror_url("git@github.com:a/b.git").unwrap(), MirrorTransport::Ssh);
        for refused in [
            "", "/data/repos/a/b.git", "../a/b.git", "file:///data/repos/a/b.git", "--upload-pack=x", "-x@h:p",
            "ext::sh", "git@h::x", "./a@b:c", "a/b@c:d", "C:\\repos", "https://", "https://a b", "ssh://-oX",
        ] {
            assert!(parse_mirror_url(refused).is_err(), "{refused:?} aurait dû être refusée");
        }
    }

    #[test]
    fn accepts_simple_names() {
        assert!(validate_slug("my-repo_1.0").is_ok());
    }

    #[test]
    fn rejects_traversal() {
        assert!(validate_slug("..").is_err());
        assert!(validate_slug("../etc").is_err());
        assert!(validate_slug("a/../b").is_err());
        assert!(validate_slug("/etc/passwd").is_err());
        assert!(validate_slug(".hidden").is_err());
        assert!(validate_slug("").is_err());
    }
}
