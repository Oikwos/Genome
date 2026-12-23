//! Integration tests for `graphql-api` that exercise real GraphQL
//! mutations/queries against a live Hiqlite (embedded, Raft-replicated
//! SQLite) instance and (for repository creation) a real on-disk bare git
//! repo via `git-core`.
//!
//! Unlike the old Postgres-backed setup, there is no external database to
//! reach: each call to `test_schema()` spins up its own single-node Hiqlite
//! instance in a fresh `tempfile::tempdir()`, with its own API/Raft ports
//! (allocated from an atomic counter so concurrently-running tests, which is
//! the default `cargo test` behavior, never clash on a `bind()`). Since each
//! test gets a wholly independent database, there is no shared-migration
//! race to guard against (unlike the old single shared Postgres database),
//! so no `OnceCell`-guarded shared-migration-run trick is needed here.
//!
//! Test isolation: every test also generates unique usernames/repo names via
//! `uuid::Uuid::new_v4()` as a second layer of isolation (relevant if this
//! ever moves back to a shared database).

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;

use async_graphql::Request;
use serde_json::json;
use uuid::Uuid;

use graphql_api::{build_schema, AppContext, GraphQLSchema, RequestContext};

/// Base port for the atomic per-test port allocator; each test reserves 2
/// consecutive ports (API + Raft).
static NEXT_PORT: AtomicU16 = AtomicU16::new(23100);

fn alloc_ports() -> (u16, u16) {
    let base = NEXT_PORT.fetch_add(2, Ordering::Relaxed);
    (base, base + 1)
}

/// Builds a fresh `AppContext` (and schema) wired up to a throwaway,
/// single-node Hiqlite instance, with `RepoManager` pointed at a throwaway
/// temp directory so created bare repos don't pollute `./data/repos`, and
/// the actions/dev-env managers constructed in a way that doesn't require a
/// reachable Docker daemon at context-construction time.
async fn test_schema() -> (GraphQLSchema, AppContext, tempfile::TempDir) {
    let data_tmp = tempfile::tempdir().expect("failed to create temp dir for hiqlite data_dir");
    let (api_port, raft_port) = alloc_ports();
    let api_addr = format!("127.0.0.1:{api_port}");
    let raft_addr = format!("127.0.0.1:{raft_port}");

    let enc_key_bytes: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(format!("test-enc-key-{api_port}").as_bytes()).into()
    };
    let node_config = hiqlite::NodeConfig {
        node_id: 1,
        nodes: vec![hiqlite::Node {
            id: 1,
            addr_raft: raft_addr.clone(),
            addr_api: api_addr.clone(),
        }],
        // `listen_addr_*` is just the bind HOST (no port) -- hiqlite derives
        // the port from the matching `Node.addr_*` entry above.
        listen_addr_api: "127.0.0.1".into(),
        listen_addr_raft: "127.0.0.1".into(),
        data_dir: data_tmp.path().to_string_lossy().to_string().into(),
        filename_db: "genome.db".into(),
        secret_raft: "test-secret-for-integration-tests-raft".to_string(),
        secret_api: "test-secret-for-integration-tests-api-".to_string(),
        enc_keys: cryptr::EncKeys {
            enc_key_active: "k1".to_string(),
            enc_keys: vec![("k1".to_string(), enc_key_bytes.to_vec())],
        },
        ..Default::default()
    };
    let db = hiqlite::start_node(node_config)
        .await
        .expect("failed to start embedded Hiqlite test instance");
    db.migrate::<migration::Migrations>()
        .await
        .expect("failed to run migrations against test database");

    let repos_tmp = tempfile::tempdir().expect("failed to create temp dir for repos root");
    let artifacts_tmp = tempfile::tempdir().expect("failed to create temp dir for artifacts root");

    let repo_manager = Arc::new(git_core::RepoManager::new(repos_tmp.path().to_path_buf()));
    let actions_executor = Arc::new(
        actions::Executor::new(artifacts_tmp.path().to_path_buf())
            .expect("failed to construct actions::Executor"),
    );
    // `connect_local` only builds a Docker client handle; it does not
    // perform any I/O against a daemon, so this succeeds even when Docker
    // Desktop is unreachable (which it currently is on this dev machine).
    let workspace_manager = Arc::new(
        dev_env::WorkspaceManager::connect_local().expect("failed to construct WorkspaceManager"),
    );
    let webhook_dispatcher = Arc::new(webhooks::WebhookDispatcher::new(db.clone(), webhooks::NetGuard::new(false)));

    let app_ctx = AppContext {
        db,
        repo_manager,
        jwt_secret: "test-secret-for-integration-tests".to_string(),
        actions_executor,
        workspace_manager,
        webhook_dispatcher,
        allow_registration: true,
    };

    let schema = build_schema(app_ctx.clone());
    (schema, app_ctx, repos_tmp)
}

/// Executes a GraphQL request with no authenticated user attached.
async fn exec(schema: &GraphQLSchema, query: &str) -> async_graphql::Response {
    let req = Request::new(query).data(RequestContext { user: None });
    schema.execute(req).await
}

/// Executes a GraphQL request as the given authenticated user. This mirrors
/// what the server's `graphql_post_handler`/`graphql_handler` do after
/// resolving an `Authorization` header (via JWT or, for PATs, via
/// `DbTokenLookup`) into `Claims` -- here we construct/obtain the `Claims`
/// directly and inject them as a per-request `RequestContext`, bypassing the
/// HTTP header-parsing layer entirely since `Schema::execute` needs no HTTP.
async fn exec_as(
    schema: &GraphQLSchema,
    query: &str,
    claims: auth::Claims,
) -> async_graphql::Response {
    let req = Request::new(query).data(RequestContext { user: Some(claims) });
    schema.execute(req).await
}

fn unique(prefix: &str) -> String {
    // Usernames/repo names are capped at 32 chars (see `validate_username`/
    // `validate_slug`), so truncate the UUID suffix to fit even the longest
    // prefix used in this file with room to spare.
    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    format!("{prefix}{suffix}")
}

fn assert_no_errors(resp: &async_graphql::Response) {
    assert!(
        resp.errors.is_empty(),
        "expected no GraphQL errors, got: {:?}",
        resp.errors
    );
}

fn data_json(resp: async_graphql::Response) -> serde_json::Value {
    resp.data
        .into_json()
        .expect("failed to serialize response data to JSON")
}

/// Registers a user via the `register` mutation, then fetches the inserted
/// row back from the DB directly so the caller has the full
/// `entity::user::Model` (in particular `id`) for constructing `Claims`.
async fn register_user(
    schema: &GraphQLSchema,
    app: &AppContext,
    username: &str,
    email: &str,
) -> entity::user::Model {
    let register_query = format!(
        r#"mutation {{
            register(username: "{username}", email: "{email}", password: "hunter2222") {{
                id
                username
            }}
        }}"#
    );
    let resp = exec(schema, &register_query).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    assert_eq!(data["register"]["username"], json!(username));

    app.db
        .query_as::<entity::user::Model, _>(
            "SELECT * FROM users WHERE username = ?1",
            hiqlite::params!(username.to_string()),
        )
        .await
        .expect("db query failed")
        .into_iter()
        .next()
        .expect("user row should exist right after register")
}

fn claims_for(user: &entity::user::Model) -> auth::Claims {
    auth::Claims {
        sub: user.id,
        username: user.username.clone(),
        is_admin: user.is_admin,
        exp: usize::MAX,
        iat: 0,
    }
}

/// Registers a user, then verifies `login` returns a JWT whose claims decode
/// to the expected subject/username -- the core register -> login flow.
#[tokio::test]
async fn register_then_login_returns_valid_jwt() {
    let (schema, app, _tmp) = test_schema().await;

    let username = unique("regtest");
    let email = format!("{username}@example.com");
    let user = register_user(&schema, &app, &username, &email).await;

    let login_query = format!(
        r#"mutation {{
            login(username: "{username}", password: "hunter2222") {{
                token
                user {{ username }}
            }}
        }}"#
    );
    let resp = exec(&schema, &login_query).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    let token = data["login"]["token"]
        .as_str()
        .expect("token should be a string")
        .to_string();
    assert_eq!(data["login"]["user"]["username"], json!(username));

    let claims = auth::verify_jwt(&token, "test-secret-for-integration-tests")
        .expect("JWT returned by login should verify against the app's jwt_secret");
    assert_eq!(claims.username, username);
    assert_eq!(claims.sub, user.id);
}

/// `login` with a wrong password must be rejected.
#[tokio::test]
async fn login_with_wrong_password_is_rejected() {
    let (schema, app, _tmp) = test_schema().await;

    let username = unique("badlogin");
    let email = format!("{username}@example.com");
    register_user(&schema, &app, &username, &email).await;

    let login_query = format!(
        r#"mutation {{
            login(username: "{username}", password: "totally-wrong-password") {{
                token
            }}
        }}"#
    );
    let resp = exec(&schema, &login_query).await;
    assert!(
        !resp.errors.is_empty(),
        "login with a wrong password should return a GraphQL error"
    );
}

/// Regression test for the personal-access-token auth path: create a PAT via
/// the `createAccessToken` mutation, then resolve it back into `Claims` the
/// same way the server's `DbTokenLookup` does (hash -> lookup `access_token`
/// row -> load owning user), and confirm those PAT-derived claims can
/// authenticate a subsequent mutation.
#[tokio::test]
async fn create_access_token_then_pat_resolved_claims_authenticate() {
    let (schema, app, _tmp) = test_schema().await;

    let username = unique("pattest");
    let email = format!("{username}@example.com");
    let user = register_user(&schema, &app, &username, &email).await;
    let claims = claims_for(&user);

    let create_pat_query = r#"mutation {
        createAccessToken(name: "ci-token") {
            token
            accessToken { id name }
        }
    }"#;
    let resp = exec_as(&schema, create_pat_query, claims.clone()).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    let pat_plaintext = data["createAccessToken"]["token"]
        .as_str()
        .expect("createAccessToken should return the plaintext token")
        .to_string();
    assert!(!pat_plaintext.is_empty());

    // Resolve the PAT back into a DB row the same way `DbTokenLookup::lookup`
    // does in `crates/server/src/main.rs`: hash the plaintext and look up the
    // `access_token` row by `token_hash`.
    let token_hash = auth::hash_token(&pat_plaintext);
    let token_row = app
        .db
        .query_as::<entity::access_token::Model, _>(
            "SELECT * FROM access_tokens WHERE token_hash = ?1",
            hiqlite::params!(token_hash),
        )
        .await
        .expect("db query failed")
        .into_iter()
        .next()
        .expect("access token row should exist after createAccessToken");
    assert_eq!(token_row.user_id, user.id);

    let resolved_user = app
        .db
        .query_as::<entity::user::Model, _>(
            "SELECT * FROM users WHERE id = ?1",
            hiqlite::params!(token_row.user_id.to_string()),
        )
        .await
        .expect("db query failed")
        .into_iter()
        .next()
        .expect("owning user should exist");
    let resolved_claims = claims_for(&resolved_user);

    // Use the PAT-resolved claims to perform an authenticated mutation,
    // proving the PAT -> Claims resolution path actually authorizes
    // requests (this is the flow that was previously broken).
    let repo_name = unique("patrepo");
    let create_repo_query = format!(
        r#"mutation {{
            createRepository(name: "{repo_name}", isPrivate: false) {{
                id
                name
            }}
        }}"#
    );
    let resp = exec_as(&schema, &create_repo_query, resolved_claims).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    assert_eq!(data["createRepository"]["name"], json!(repo_name));
}

/// `createRepository` must both insert a `repository` row AND create a real
/// bare git repository on disk via `git-core` (in the temp `REPOS_ROOT_PATH`
/// used for this test, not the real `./data/repos`).
#[tokio::test]
async fn create_repository_inserts_row_and_creates_bare_repo_on_disk() {
    let (schema, app, repos_tmp) = test_schema().await;

    let username = unique("repoowner");
    let email = format!("{username}@example.com");
    let user = register_user(&schema, &app, &username, &email).await;
    let claims = claims_for(&user);

    let repo_name = unique("myrepo");
    let create_repo_query = format!(
        r#"mutation {{
            createRepository(name: "{repo_name}", description: "test repo", isPrivate: true) {{
                id
                name
                isPrivate
            }}
        }}"#
    );
    let resp = exec_as(&schema, &create_repo_query, claims).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    assert_eq!(data["createRepository"]["name"], json!(repo_name));
    assert_eq!(data["createRepository"]["isPrivate"], json!(true));

    let repo_row = app
        .db
        .query_as::<entity::repository::Model, _>(
            "SELECT * FROM repositories WHERE name = ?1 AND owner_id = ?2",
            hiqlite::params!(repo_name.clone(), user.id.to_string()),
        )
        .await
        .expect("db query failed")
        .into_iter()
        .next()
        .expect("repository row should exist after createRepository");
    assert!(repo_row.is_private);

    // Real bare repo on disk: `RepoManager` lays repos out as
    // `{root}/{owner}/{name}.git`.
    let expected_repo_path = repos_tmp.path().join(&username).join(format!("{repo_name}.git"));
    assert!(
        expected_repo_path.is_dir(),
        "expected bare repo directory to exist at {expected_repo_path:?}"
    );
    assert!(
        expected_repo_path.join("HEAD").is_file(),
        "expected bare repo to contain a HEAD file (i.e. actually be a git repo), checked at {expected_repo_path:?}"
    );
}

/// `createIssue` -> `updateIssue` (closing it) lifecycle: confirms the issue
/// starts open, and that setting `state: "closed"` actually persists the
/// state change (and sets `closedAt`).
#[tokio::test]
async fn create_issue_then_close_it_updates_state() {
    let (schema, app, _tmp) = test_schema().await;

    let username = unique("issueuser");
    let email = format!("{username}@example.com");
    let user = register_user(&schema, &app, &username, &email).await;
    let claims = claims_for(&user);

    let repo_name = unique("issuerepo");
    let create_repo_query = format!(
        r#"mutation {{ createRepository(name: "{repo_name}", isPrivate: false) {{ id }} }}"#
    );
    let resp = exec_as(&schema, &create_repo_query, claims.clone()).await;
    assert_no_errors(&resp);
    let repo_id = data_json(resp)["createRepository"]["id"]
        .as_str()
        .expect("repo id should be a string")
        .to_string();

    let create_issue_query = format!(
        r#"mutation {{
            createIssue(repoId: "{repo_id}", title: "Something is broken", body: "details here") {{
                id
                number
                state
            }}
        }}"#
    );
    let resp = exec_as(&schema, &create_issue_query, claims.clone()).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    assert_eq!(data["createIssue"]["state"], json!("open"));
    let issue_id = data["createIssue"]["id"]
        .as_str()
        .expect("issue id should be a string")
        .to_string();

    let update_issue_query = format!(
        r#"mutation {{
            updateIssue(issueId: "{issue_id}", state: "closed") {{
                id
                state
            }}
        }}"#
    );
    let resp = exec_as(&schema, &update_issue_query, claims).await;
    assert_no_errors(&resp);
    let data = data_json(resp);
    assert_eq!(data["updateIssue"]["state"], json!("closed"));

    let issue_row = app
        .db
        .query_as::<entity::issue::Model, _>(
            "SELECT * FROM issues WHERE id = ?1",
            hiqlite::params!(issue_id.clone()),
        )
        .await
        .expect("db query failed")
        .into_iter()
        .next()
        .expect("issue row should exist");
    assert_eq!(issue_row.state, entity::issue::state::CLOSED);
    assert!(issue_row.closed_at.is_some());
}

/// A user with no relationship to a private repository must not be able to
/// create an issue on it -- exercises the `repo_permission` check on the
/// `createIssue` mutation as a stand-in "gated mutation rejection" case
/// (simpler to set up deterministically than a full branch-protection +
/// PR-review-count `mergePullRequest` scenario, and covers the same
/// authorization-gate code path).
#[tokio::test]
async fn create_issue_on_private_repo_by_unrelated_user_is_forbidden() {
    let (schema, app, _tmp) = test_schema().await;

    let owner_username = unique("privowner");
    let owner_email = format!("{owner_username}@example.com");
    let owner = register_user(&schema, &app, &owner_username, &owner_email).await;
    let owner_claims = claims_for(&owner);

    let repo_name = unique("privaterepo");
    let create_repo_query = format!(
        r#"mutation {{ createRepository(name: "{repo_name}", isPrivate: true) {{ id }} }}"#
    );
    let resp = exec_as(&schema, &create_repo_query, owner_claims).await;
    assert_no_errors(&resp);
    let repo_id = data_json(resp)["createRepository"]["id"]
        .as_str()
        .expect("repo id should be a string")
        .to_string();

    let outsider_username = unique("outsider");
    let outsider_email = format!("{outsider_username}@example.com");
    let outsider = register_user(&schema, &app, &outsider_username, &outsider_email).await;
    let outsider_claims = claims_for(&outsider);

    let create_issue_query = format!(
        r#"mutation {{
            createIssue(repoId: "{repo_id}", title: "should not be allowed") {{
                id
            }}
        }}"#
    );
    let resp = exec_as(&schema, &create_issue_query, outsider_claims).await;
    assert!(
        !resp.errors.is_empty(),
        "an unrelated user should be forbidden from creating an issue on a private repo"
    );
}

/// Inscription fermée : le premier compte passe, puis seul un admin en crée (c'est ainsi qu'OxaDash procède).
#[tokio::test]
async fn closed_registration_only_lets_admins_create_accounts() {
    let (_, mut app, _tmp) = test_schema().await;
    app.allow_registration = false;
    let schema = build_schema(app.clone());
    let first = register_user(&schema, &app, "alice", "alice@example.com").await;

    let register = r#"mutation { register(username: "mallory", email: "m@example.com", password: "hunter2222") { id } }"#;
    for resp in [exec(&schema, register).await, exec_as(&schema, register, claims_for(&first)).await] {
        assert_eq!(resp.errors[0].message, "registration is closed");
    }
    let admin = auth::Claims { is_admin: true, ..claims_for(&first) };
    assert_no_errors(&exec_as(&schema, register, admin).await);
}

/// Un dépôt privé est invisible pour un anonyme et pour un tiers, et lisible par son propriétaire. Un tiers ne
/// peut pas non plus le faire cloner dans son espace de développement.
#[tokio::test]
async fn private_repository_is_hidden_from_strangers() {
    let (schema, app, _tmp) = test_schema().await;
    let owner = register_user(&schema, &app, "alice", "alice@example.com").await;
    let outsider = register_user(&schema, &app, "mallory", "mallory@example.com").await;

    let create = r#"mutation { createRepository(name: "priv", isPrivate: true) { id } }"#;
    let resp = exec_as(&schema, create, claims_for(&owner)).await;
    assert_no_errors(&resp);
    let repo_id = data_json(resp)["createRepository"]["id"].as_str().unwrap().to_string();

    let query = r#"{ repository(owner: "alice", name: "priv") { name } }"#;
    for resp in [exec(&schema, query).await, exec_as(&schema, query, claims_for(&outsider)).await] {
        assert_no_errors(&resp);
        assert!(data_json(resp)["repository"].is_null());
    }
    let resp = exec_as(&schema, query, claims_for(&owner)).await;
    assert_eq!(data_json(resp)["repository"]["name"], json!("priv"));

    let workspace = format!(r#"mutation {{ createDevWorkspace(name: "w", repoId: "{repo_id}") {{ id }} }}"#);
    let resp = exec_as(&schema, &workspace, claims_for(&outsider)).await;
    assert_eq!(resp.errors[0].message, "forbidden");
}

/// Miroirs : pas de chemin local (il lirait les dépôts des autres), et la clé SSH du serveur est réservée aux
/// administrateurs du site.
#[tokio::test]
async fn mirror_url_is_restricted() {
    let (schema, app, _tmp) = test_schema().await;
    let user = register_user(&schema, &app, "alice", "alice@example.com").await;
    let resp = exec_as(
        &schema,
        r#"mutation { createRepository(name: "copy", isPrivate: true) { id } }"#,
        claims_for(&user),
    )
    .await;
    let repo_id = data_json(resp)["createRepository"]["id"].as_str().unwrap().to_string();
    let mutation = |url: &str| format!(r#"mutation {{ setRepoMirror(repoId: "{repo_id}", remoteUrl: "{url}") }}"#);

    for url in ["/data/repos/bob/secret.git", "file:///data/repos/bob/secret.git", "git@github.com:org/secret.git"] {
        let resp = exec_as(&schema, &mutation(url), claims_for(&user)).await;
        assert!(!resp.errors.is_empty(), "{url} aurait dû être refusée");
    }
    let resp = exec_as(&schema, &mutation("https://github.com/org/public.git"), claims_for(&user)).await;
    assert_no_errors(&resp);
    let mut admin = claims_for(&user);
    admin.is_admin = true;
    let resp = exec_as(&schema, &mutation("git@github.com:org/secret.git"), admin).await;
    assert_no_errors(&resp);
}

/// Un utilisateur et une organisation ne peuvent pas porter le même nom.
#[tokio::test]
async fn user_and_organization_names_do_not_collide() {
    let (schema, app, _tmp) = test_schema().await;
    let alice = register_user(&schema, &app, "alice", "alice@example.com").await;
    let create_org = |name: &str| format!(r#"mutation {{ createOrganization(name: "{name}") {{ id }} }}"#);

    let resp = exec_as(&schema, &create_org("alice"), claims_for(&alice)).await;
    assert!(!resp.errors.is_empty());
    assert_no_errors(&exec_as(&schema, &create_org("acme"), claims_for(&alice)).await);
    let resp = exec(
        &schema,
        r#"mutation { register(username: "acme", email: "x@example.com", password: "hunter2222") { id } }"#,
    )
    .await;
    assert!(!resp.errors.is_empty());
}

/// Seuls comptent les avis favorables de personnes ayant le droit d'écriture, hors auteur, une fois chacune.
#[tokio::test]
async fn required_reviews_ignore_author_and_readers() {
    let (schema, app, _tmp) = test_schema().await;
    let owner = register_user(&schema, &app, "alice", "alice@example.com").await;
    let reader = register_user(&schema, &app, "mallory", "mallory@example.com").await;
    let writer = register_user(&schema, &app, "bobby", "bobby@example.com").await;

    let create = r#"mutation { createRepository(name: "pub", isPrivate: false) { id } }"#;
    let resp = exec_as(&schema, create, claims_for(&owner)).await;
    let repo_id = data_json(resp)["createRepository"]["id"].as_str().unwrap().to_string();
    let pr_id = Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    app.db
        .execute(
            "INSERT INTO pull_requests (id, repo_id, number, title, author_id, source_branch, target_branch, state, created_at) \
             VALUES (?1, ?2, 1, 't', ?3, 'dev', 'main', 'open', ?4)",
            hiqlite::params!(pr_id.clone(), repo_id.clone(), owner.id.to_string(), now),
        )
        .await
        .unwrap();
    let rule = format!(
        r#"mutation {{ createBranchProtectionRule(repoId: "{repo_id}", branchPattern: "main", requireReviewsCount: 1) {{ id }} }}"#
    );
    assert_no_errors(&exec_as(&schema, &rule, claims_for(&owner)).await);

    let approve = format!(r#"mutation {{ submitPullRequestReview(prId: "{pr_id}", state: "approved") {{ id }} }}"#);
    let merge = format!(r#"mutation {{ mergePullRequest(prId: "{pr_id}") {{ id }} }}"#);
    for user in [&owner, &reader, &reader] {
        assert_no_errors(&exec_as(&schema, &approve, claims_for(user)).await);
    }
    let resp = exec_as(&schema, &merge, claims_for(&owner)).await;
    assert!(resp.errors[0].message.contains("only 0 found"), "{:?}", resp.errors);

    let add = format!(
        r#"mutation {{ addCollaborator(repoId: "{repo_id}", username: "{}", permission: "write") }}"#,
        writer.username
    );
    assert_no_errors(&exec_as(&schema, &add, claims_for(&owner)).await);
    assert_no_errors(&exec_as(&schema, &approve, claims_for(&writer)).await);
    // La protection est satisfaite : l'erreur restante vient de git (dépôt vide, branches absentes).
    let resp = exec_as(&schema, &merge, claims_for(&owner)).await;
    assert!(!resp.errors[0].message.contains("branch protection"), "{:?}", resp.errors);
}

/// Sur un dépôt public, la configuration est réservée à son administrateur et l'e-mail à l'intéressé.
#[tokio::test]
async fn public_repository_hides_settings_and_emails() {
    let (schema, app, _tmp) = test_schema().await;
    let mut users = Vec::new();
    for prefix in ["own", "out"] {
        let username = unique(prefix);
        users.push(register_user(&schema, &app, &username, &format!("{username}@example.com")).await);
    }
    let (owner, outsider) = (&users[0], &users[1]);

    let create = r#"mutation { createRepository(name: "pub", isPrivate: false) { id } }"#;
    let resp = exec_as(&schema, create, claims_for(owner)).await;
    assert_no_errors(&resp);
    let repo_id = data_json(resp)["createRepository"]["id"].as_str().unwrap().to_string();
    let hook = format!(
        r#"mutation {{ createWebhook(repoId: "{repo_id}", targetUrl: "https://hooks.example.com/token", secret: "s", events: ["push"]) {{ id }} }}"#
    );
    assert_no_errors(&exec_as(&schema, &hook, claims_for(owner)).await);

    for field in ["webhooks { targetUrl }", "secretNames", "collaborators { permission }"] {
        let query = format!(r#"{{ repository(owner: "{}", name: "pub") {{ name {field} }} }}"#, owner.username);
        let anonymous = exec(&schema, &query).await;
        assert!(!anonymous.errors.is_empty(), "{field} lisible par un anonyme");
        let other = exec_as(&schema, &query, claims_for(outsider)).await;
        assert!(!other.errors.is_empty(), "{field} lisible par un tiers");
        assert_no_errors(&exec_as(&schema, &query, claims_for(owner)).await);
    }

    let query = format!(r#"{{ user(username: "{}") {{ username email }} }}"#, owner.username);
    let email = |resp: async_graphql::Response| {
        assert_no_errors(&resp);
        data_json(resp)["user"]["email"].clone()
    };
    assert_eq!(email(exec(&schema, &query).await), json!(null));
    assert_eq!(email(exec_as(&schema, &query, claims_for(outsider)).await), json!(null));
    assert_eq!(email(exec_as(&schema, &query, claims_for(owner)).await), json!(owner.email));
    let admin = auth::Claims { is_admin: true, ..claims_for(outsider) };
    assert_eq!(email(exec_as(&schema, &query, admin).await), json!(owner.email));

    // La connexion part d'une requête anonyme, mais répond à l'intéressé.
    let login = format!(r#"mutation {{ login(username: "{}", password: "hunter2222") {{ user {{ email }} }} }}"#, owner.username);
    let resp = exec(&schema, &login).await;
    assert_no_errors(&resp);
    assert_eq!(data_json(resp)["login"]["user"]["email"], json!(owner.email));
}
