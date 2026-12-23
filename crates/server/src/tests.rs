//! Contrôles d'accès des routes HTTP, contre une vraie base embarquée et un vrai dépôt git.

use super::*;
use base64::Engine;

const JWT_SECRET: &str = "test-secret";

struct Fixture {
    state: ServerState,
    _tmp: tempfile::TempDir,
}

/// alice possède `priv` (privé) et `pub` (public) ; mallory possède un homonyme `priv` ; root est administrateur.
/// Le jeton d'accès de chacun est `<nom>-pat`.
async fn fixture(api_port: u16) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let db = hiqlite::start_node(hiqlite::NodeConfig {
        node_id: 1,
        nodes: vec![hiqlite::Node {
            id: 1,
            addr_raft: format!("127.0.0.1:{}", api_port + 1),
            addr_api: format!("127.0.0.1:{api_port}"),
        }],
        listen_addr_api: "127.0.0.1".into(),
        listen_addr_raft: "127.0.0.1".into(),
        data_dir: root.join("db").to_string_lossy().to_string().into(),
        filename_db: "genome.db".into(),
        secret_raft: hiqlite_secret(JWT_SECRET, "raft"),
        secret_api: hiqlite_secret(JWT_SECRET, "api"),
        enc_keys: cryptr::EncKeys {
            enc_key_active: "k1".to_string(),
            enc_keys: vec![("k1".to_string(), vec![7u8; 32])],
        },
        ..Default::default()
    })
    .await
    .unwrap();
    db.migrate::<migration::Migrations>().await.unwrap();

    let repo_manager = Arc::new(git_core::RepoManager::new(root.join("repos")));
    let now = chrono::Utc::now().to_rfc3339();
    for (name, is_admin) in [("alice", false), ("mallory", false), ("root", true)] {
        let id = Uuid::new_v4().to_string();
        db.execute(
            "INSERT INTO users (id, username, email, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, 'x', ?4, ?5)",
            params!(id.clone(), name, format!("{name}@example.com"), is_admin, now.clone()),
        )
        .await
        .unwrap();
        db.execute(
            "INSERT INTO access_tokens (id, user_id, token_hash, name, scopes) VALUES (?1, ?2, ?3, 't', '[]')",
            params!(Uuid::new_v4().to_string(), id.clone(), auth::hash_token(&format!("{name}-pat"))),
        )
        .await
        .unwrap();
        for (repo, private) in [("priv", true), ("pub", false)] {
            if name == "root" || (name == "mallory" && repo == "pub") {
                continue;
            }
            repo_manager.init_repo(name, repo).unwrap();
            db.execute(
                "INSERT INTO repositories (id, owner_type, owner_id, name, is_private, default_branch, created_at) \
                 VALUES (?1, 'user', ?2, ?3, ?4, 'main', ?5)",
                params!(Uuid::new_v4().to_string(), id.clone(), repo, private, now.clone()),
            )
            .await
            .unwrap();
        }
    }
    repo_manager.init_wiki("alice", "priv").unwrap();

    let app_ctx = AppContext {
        db: db.clone(),
        repo_manager,
        jwt_secret: JWT_SECRET.to_string(),
        actions_executor: Arc::new(actions::Executor::new(root.join("artifacts")).unwrap()),
        workspace_manager: Arc::new(dev_env::WorkspaceManager::connect_local().unwrap()),
        webhook_dispatcher: Arc::new(webhooks::WebhookDispatcher::new(db, webhooks::NetGuard::new(false))),
        allow_registration: false,
    };
    let config = Config {
        data_dir: String::new(),
        hiqlite_api_addr: String::new(),
        hiqlite_raft_addr: String::new(),
        jwt_secret: JWT_SECRET.to_string(),
        repos_root_path: String::new(),
        listen_addr: String::new(),
        docker_socket_path: String::new(),
        secrets_encryption_key: None,
        ssh_listen_addr: String::new(),
        ssh_host_key_path: String::new(),
        frontend_url: String::new(),
        packages_root_path: root.join("packages").to_string_lossy().to_string(),
        admin_bootstrap_token: None,
        allow_private_network_targets: false,
        allow_registration: false,
    };
    let schema = graphql_api::build_schema(app_ctx.clone());
    Fixture { state: ServerState { schema, app_ctx, config }, _tmp: tmp }
}

fn headers(authorization: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    if !authorization.is_empty() {
        h.insert(header::AUTHORIZATION, authorization.parse().unwrap());
    }
    h
}

fn basic(user: &str) -> String {
    let credentials = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{user}-pat"));
    format!("Basic {credentials}")
}

fn status(result: ServerResult<Response>) -> StatusCode {
    result.into_response().status()
}

#[tokio::test]
async fn git_http_enforces_repository_permissions() {
    let f = fixture(24100).await;
    let refs = |repo: &'static str, service: &'static str, authorization: String| {
        let state = f.state.clone();
        async move {
            let query = HashMap::from([("service".to_string(), service.to_string())]);
            info_refs_handler(
                State(state),
                AxumPath(("alice".to_string(), repo.to_string())),
                Query(query),
                headers(&authorization),
            )
            .await
        }
    };
    const PULL: &str = "git-upload-pack";
    const PUSH: &str = "git-receive-pack";

    // Anonyme : seulement la lecture du dépôt public ; le défi Basic déclenche l'envoi des identifiants par git.
    let refused = refs("priv.git", PULL, String::new()).await.into_response();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(refused.headers().contains_key(header::WWW_AUTHENTICATE));
    assert_eq!(status(refs("priv.wiki.git", PULL, String::new()).await), StatusCode::UNAUTHORIZED);
    assert_eq!(status(refs("pub.git", PUSH, String::new()).await), StatusCode::UNAUTHORIZED);
    // Un dépôt absent ne se distingue pas d'un dépôt privé.
    assert_eq!(status(refs("absent.git", PULL, String::new()).await), StatusCode::UNAUTHORIZED);

    // Un tiers ne voit pas le dépôt privé et n'écrit pas dans le public.
    assert_eq!(status(refs("priv.git", PULL, basic("mallory")).await), StatusCode::NOT_FOUND);
    assert_eq!(status(refs("pub.git", PUSH, basic("mallory")).await), StatusCode::NOT_FOUND);

    // Les autres routes appliquent le même contrôle.
    let path = || AxumPath(("alice".to_string(), "priv.git".to_string()));
    let pull = upload_pack_handler(State(f.state.clone()), path(), headers(""), Bytes::new()).await;
    assert_eq!(status(pull), StatusCode::UNAUTHORIZED);
    let push = receive_pack_handler(State(f.state.clone()), path(), headers(&basic("mallory")), Bytes::new()).await;
    assert_eq!(status(push), StatusCode::NOT_FOUND);

    // Droits accordés, vérifiés sans dépendre des exécutables git du poste.
    use auth::Permission::{Read, Write};
    for (repo, authorization, required) in [
        ("priv.git", basic("alice"), Write),
        ("priv", "token alice-pat".to_string(), Write),
        ("pub.git", String::new(), Read),
        ("pub.git", basic("mallory"), Read),
    ] {
        let target = authorize_git(&f.state.app_ctx, &headers(&authorization), "alice", repo, required).await;
        assert!(target.is_ok_and(|t| !t.is_wiki), "{repo} {authorization}");
    }
    let wiki = authorize_git(&f.state.app_ctx, &headers(&basic("alice")), "alice", "priv.wiki.git", Write).await;
    assert!(wiki.is_ok_and(|t| t.is_wiki));
}

#[tokio::test]
async fn push_protection_reads_rules_of_the_right_owner() {
    let f = fixture(24110).await;
    let db = &f.state.app_ctx.db;
    let mut owners = Vec::new();
    for owner in ["alice", "mallory"] {
        let rows = db
            .query_map::<entity::repository::Model, _>(REPO_BY_OWNER_AND_NAME, params!(owner, "priv"))
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        owners.push(rows[0].owner_id);
    }
    assert_ne!(owners[0], owners[1]);
}

#[tokio::test]
async fn deactivated_account_loses_its_jwt() {
    let f = fixture(24120).await;
    let app = &f.state.app_ctx;
    let alice = authenticate(app, &headers("token alice-pat")).await.unwrap();
    // JWT encore valide, émis quand le compte était administrateur.
    let input = auth::ClaimsInput { sub: alice.sub, username: alice.username.clone(), is_admin: true };
    let bearer = headers(&format!("Bearer {}", auth::create_jwt(input, JWT_SECRET, 1).unwrap()));

    assert!(!authenticate(app, &bearer).await.unwrap().is_admin);
    app.db
        .execute(
            "UPDATE users SET deactivated_at = ?1 WHERE id = ?2",
            params!(chrono::Utc::now().to_rfc3339(), alice.sub.to_string()),
        )
        .await
        .unwrap();
    assert!(authenticate(app, &bearer).await.is_none());
}

#[tokio::test]
async fn runner_routes_are_reserved_to_admins() {
    let f = fixture(24130).await;
    let claim = |authorization: &'static str| runner_claim_handler(State(f.state.clone()), headers(authorization));
    assert_eq!(status(claim("").await), StatusCode::UNAUTHORIZED);
    assert_eq!(status(claim("token mallory-pat").await), StatusCode::UNAUTHORIZED);
    assert_eq!(status(claim("token root-pat").await), StatusCode::NO_CONTENT);

    let body = RunnerCompleteRequest { status: "success".to_string(), logs: String::new(), result: None };
    let complete = runner_complete_handler(
        State(f.state.clone()),
        headers("token mallory-pat"),
        AxumPath(Uuid::new_v4().to_string()),
        axum::Json(body),
    );
    assert_eq!(status(complete.await), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn package_path_stays_in_owner_directory() {
    let f = fixture(24140).await;
    let upload = |name: &str, version: &str| {
        package_upload_handler(
            State(f.state.clone()),
            headers("token alice-pat"),
            AxumPath(("alice".to_string(), name.to_string(), version.to_string())),
            Bytes::from_static(b"x"),
        )
    };
    assert_eq!(status(upload("../../evil", "1.0").await), StatusCode::BAD_REQUEST);
    assert_eq!(status(upload("lib", "../../1.0").await), StatusCode::BAD_REQUEST);
    assert_eq!(status(upload("lib", "1.0.0+build").await), StatusCode::CREATED);
}

#[tokio::test]
async fn workspace_proxy_is_reserved_to_its_owner() {
    let f = fixture(24150).await;
    let app = &f.state.app_ctx;
    let alice = authenticate(app, &headers("token alice-pat")).await.unwrap();
    let id = Uuid::new_v4().to_string();
    app.db
        .execute(
            "INSERT INTO dev_workspaces (id, owner_id, name, image, status, created_at) VALUES (?1, ?2, 'w', 'i', 'running', ?3)",
            params!(id.clone(), alice.sub.to_string(), chrono::Utc::now().to_rfc3339()),
        )
        .await
        .unwrap();
    let request = |authorization: &str| {
        let mut req = Request::new(axum::body::Body::empty());
        *req.headers_mut() = headers(authorization);
        req
    };
    // Port par défaut et port nommé.
    for (authorization, expected) in [
        ("", StatusCode::UNAUTHORIZED),
        ("token mallory-pat", StatusCode::NOT_FOUND),
        // La propriétaire passe le contrôle : l'erreur vient de l'espace, qui n'a pas de conteneur.
        ("token alice-pat", StatusCode::BAD_REQUEST),
    ] {
        let path = AxumPath((id.clone(), "x".to_string()));
        let default = workspace_proxy_handler(State(f.state.clone()), path, request(authorization)).await;
        assert_eq!(status(default), expected, "{authorization}");
        let path = AxumPath((id.clone(), "http".to_string(), "x".to_string()));
        let named = workspace_proxy_named_handler(State(f.state.clone()), path, request(authorization)).await;
        assert_eq!(status(named), expected, "{authorization}");
    }
}

#[tokio::test]
async fn bootstrap_token_never_joins_a_squatted_admin_account() {
    let f = fixture(24160).await;
    let app = &f.state.app_ctx;
    let squatter = Uuid::new_v4();
    app.db
        .execute(
            "INSERT INTO users (id, username, email, password_hash, is_admin, created_at) VALUES (?1, 'admin', 'm@example.com', 'x', 0, ?2)",
            params!(squatter.to_string(), chrono::Utc::now().to_rfc3339()),
        )
        .await
        .unwrap();
    // État laissé par une version précédente : le jeton appartient déjà au compte usurpé.
    app.db
        .execute(
            "INSERT INTO access_tokens (id, user_id, token_hash, name, scopes) VALUES (?1, ?2, ?3, 't', '[]')",
            params!(Uuid::new_v4().to_string(), squatter.to_string(), auth::hash_token("boot")),
        )
        .await
        .unwrap();

    bootstrap_admin_token(&app.db, "boot").await.unwrap();
    let owner = authenticate(app, &headers("token boot")).await.unwrap();
    assert!(owner.is_admin);
    assert_ne!(owner.sub, squatter);

    // Un redémarrage ne crée pas un second compte.
    bootstrap_admin_token(&app.db, "boot").await.unwrap();
    assert_eq!(authenticate(app, &headers("token boot")).await.unwrap().sub, owner.sub);
}
