//! Garde contre les requêtes vers le réseau interne : l'URL d'un webhook ou d'un miroir est choisie par un
//! utilisateur, mais c'est le serveur qui s'y connecte.

use std::net::{IpAddr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{RequestBuilder, Url};

#[derive(Clone)]
pub struct NetGuard {
    allow_private: bool,
    client: reqwest::Client,
}

impl NetGuard {
    /// `allow_private` lève toute restriction (instance auto-hébergée qui vise son propre réseau).
    pub fn new(allow_private: bool) -> Self {
        // Aucune redirection suivie : elle pourrait mener à une adresse interne.
        let mut builder = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none());
        if !allow_private {
            // Un proxy ferait lui-même la résolution, hors de portée du contrôle.
            builder = builder.no_proxy().dns_resolver(std::sync::Arc::new(PublicResolver));
        }
        Self {
            allow_private,
            client: builder.build().expect("webhook HTTP client"),
        }
    }

    /// Prépare un POST vers `url`. Un nom d'hôte est vérifié à la connexion, par [`PublicResolver`] ; une
    /// adresse écrite telle quelle ne passe pas par le résolveur et est donc vérifiée ici.
    pub fn post(&self, url: &str) -> anyhow::Result<RequestBuilder> {
        let url = Url::parse(url)?;
        if !self.allow_private && literal_ip(&url).is_some_and(|ip| !is_public(ip)) {
            anyhow::bail!("address is not public");
        }
        Ok(self.client.post(url))
    }

    /// Options globales et URL à donner à `git fetch` pour un miroir déjà accepté par
    /// `git_core::parse_mirror_url`. En HTTP, git ne peut joindre que les adresses vérifiées ici.
    pub async fn git_remote(&self, remote_url: &str) -> anyhow::Result<(Vec<String>, String)> {
        if self.allow_private {
            return Ok((vec![], remote_url.to_string()));
        }
        let url = match Url::parse(remote_url) {
            Ok(url) => url,
            // Forme `git@hote:chemin`.
            Err(_) => {
                let host = remote_url.split_once('@').and_then(|(_, rest)| rest.split_once(':')).map(|(host, _)| host);
                resolve_public(host.unwrap_or_default(), 22).await?;
                return Ok((vec![], remote_url.to_string()));
            }
        };
        let host = url.host_str().unwrap_or_default();
        let port = url.port_or_known_default().unwrap_or(22);
        let addrs = resolve_public(host.trim_matches(['[', ']']), port).await?;
        if url.scheme() == "ssh" {
            // ponytail: vérifié mais non épinglé ; les miroirs SSH sont réservés aux administrateurs du site.
            return Ok((vec![], remote_url.to_string()));
        }
        // curl et le résolveur ne traitent pas forcément le point final pareil : l'épinglage serait ignoré.
        anyhow::ensure!(!host.ends_with('.'), "invalid mirror host");

        let mut options = vec!["http.followRedirects=false".to_string(), "http.proxy=".to_string()];
        if literal_ip(&url).is_none() {
            let ips: Vec<String> = addrs
                .iter()
                .map(|a| match a.ip() {
                    IpAddr::V4(ip) => ip.to_string(),
                    IpAddr::V6(ip) => format!("[{ip}]"),
                })
                .collect();
            options.push(format!("http.curloptResolve={host}:{port}:{}", ips.join(",")));
        }
        let args = options.into_iter().flat_map(|o| ["-c".to_string(), o]).collect();
        // L'URL normalisée, pour que git lise le même hôte que nous.
        Ok((args, url.to_string()))
    }
}

/// Résolveur du client HTTP : la connexion se fait sur les adresses rendues, sans seconde résolution.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addrs = resolve_public(name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

async fn resolve_public(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = tokio::net::lookup_host((host, port)).await?.filter(|a| is_public(a.ip())).collect();
    if addrs.is_empty() {
        return Err(std::io::Error::other(format!("{host} has no public address")));
    }
    Ok(addrs)
}

fn literal_ip(url: &Url) -> Option<IpAddr> {
    url.host_str()?.trim_matches(['[', ']']).parse().ok()
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(matches!(a, 0 | 10 | 127 | 224..)
                || (a == 100 && (64..128).contains(&b)) // CGNAT
                || (a == 169 && b == 254) // lien-local, métadonnées
                || (a == 172 && (16..32).contains(&b))
                || (a == 192 && b == 168)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        // Seul 2000::/3 est routable : écarte ::1, fe80::/10, fc00::/7 et les IPv4 mappées.
        IpAddr::V6(ip) => {
            // NAT64 (réseau IPv6 seul avec DNS64) : c'est l'IPv4 contenue qui est jointe.
            if let [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] = ip.segments() {
                return is_public(IpAddr::V4((u32::from(hi) << 16 | u32::from(lo)).into()));
            }
            let [a, b, ..] = ip.segments();
            (0x2000..0x4000).contains(&a)
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8)) // Teredo et usages spéciaux, documentation
                && a != 0x2002 // 6to4, qui contient une IPv4
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn only_public_addresses_are_accepted() {
        for ip in [
            "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
            "192.168.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1",
            "fd00:ec2::254", "ff02::1", "::ffff:10.0.0.1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b:1::808:808", "2002:a00:1::",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "100.128.0.1", "172.32.0.1", "192.0.66.1", "2606:4700::1111", "2a01:4f8::1", "2001:41d0::1", "64:ff9b::808:808"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn webhook_client_refuses_internal_targets_and_redirects() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0; 1024]).await;
                let reply = b"HTTP/1.1 307 R\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(reply).await;
            }
        });

        let guard = NetGuard::new(false);
        for host in ["127.0.0.1", "2130706433", "0x7f.1", "[::1]", "[::ffff:127.0.0.1]"] {
            assert!(guard.post(&format!("http://{host}:{port}/")).is_err(), "{host}");
        }
        // Un nom n'est refusé qu'après résolution, donc à l'envoi.
        let url = format!("http://localhost:{port}/");
        assert!(guard.post(&url).unwrap().send().await.is_err());

        let response = NetGuard::new(true).post(&url).unwrap().send().await.unwrap();
        assert_eq!(response.status(), 307);
    }

    #[tokio::test]
    async fn mirrors_use_the_same_guard() {
        let guard = NetGuard::new(false);
        for url in [
            "http://127.0.0.1/a.git", "http://localhost:8080/a.git", "https://[::1]/a.git", "http://2130706433/a.git",
            "ssh://git@127.0.0.1/a.git", "ssh://git@localhost/a.git", "git@localhost:a.git",
        ] {
            assert!(guard.git_remote(url).await.is_err(), "{url}");
        }
        let (args, url) = guard.git_remote("https://1.1.1.1/a.git").await.unwrap();
        assert!(args.contains(&"http.followRedirects=false".to_string()));
        assert_eq!(url, "https://1.1.1.1/a.git");
        assert!(NetGuard::new(true).git_remote("http://127.0.0.1/a.git").await.is_ok());
    }
}
