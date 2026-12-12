//! API routes for ELITERAMA server

use actix_web::{web, HttpRequest, HttpResponse, Responder};
use uuid::Uuid;

use crate::errors::{AppError, Result};
use crate::models::srs::{SRSItem, SM2Engine, SRSEngine};
use crate::models::user::{
    AdminAttemptItem, AdminDayPoint, AdminOverview, AdminSubjectProgress, AdminUserListItem,
    AuthEvent, AuthResponse, CreateUserRequest, GradePlanCount, LoginRequest,
    ChannelStat, CohortStat, DeviceStat, GrowthStats, PageStat, ReferrerStat, SectionStat,
    SendMessageRequest, SubscriptionStats, UpdatePlanRequest, UtmStat, User, UserMessage,
    UserResponse, UserSession, GeoCityStat, GeoCountryStat, GeoDeptStat, GeoStats,
    AudiencePeriod, AudiencePoint, AudienceStats, LiveCity, LivePerson, LiveStats, LiveZone,
};
use crate::models::subject::{CreateSubjectRequest, Subject, SubjectResponse, UpdateSubjectRequest};
use crate::models::learning_module::{
    CreateLearningModuleRequest, LearningModule, LearningModuleResponse,
    ModuleMedia, UpdateLearningModuleRequest, UpsertModuleMediaRequest,
};
use crate::models::progress::{DayActivity, ProgressDashboard, SubjectProgress, UserProgress};
use crate::models::exercise::{
    AttemptListItem, CreateExerciseRequest, Exercise, ExerciseAttempt, ExerciseResponse,
    SubmitAttemptRequest, UpdateExerciseRequest,
};
use crate::models::exam::{
    Exam, ExamAttempt, ExamAttemptHistoryItem, ExamCorrection, ExamDetail,
    ExamListItem, ExamQuestion, ExamQuestionPublic, GradeExamAttemptRequest,
    SubmitExamAttemptRequest,
};
use crate::AppState;
use crate::utils::{geo, jwt};

/// Extract the authenticated user from the Authorization header
async fn current_user(req: &HttpRequest, state: &web::Data<AppState>) -> Result<User> {
    let header = req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::Auth("Missing Authorization header".to_string()))?;

    let token = header
        .strip_prefix("Bearer ")
        .ok_or_else(|| AppError::Auth("Invalid Authorization scheme".to_string()))?;

    let claims = jwt::decode_token(token, &state.config.jwt_secret)?;
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| AppError::Auth("Invalid user id in token".to_string()))?;

    let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1 AND is_active = true")
        .bind(user_id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::Auth("User not found or inactive".to_string()))?;

    Ok(user)
}

/// Extract the authenticated user and require the admin role.
async fn require_admin(http_req: &HttpRequest, state: &web::Data<AppState>) -> Result<User> {
    let user = current_user(http_req, state).await?;
    if user.role != "admin" {
        return Err(AppError::Authorization("Admin role required".to_string()));
    }
    Ok(user)
}

// =====================================================================
// RATE LIMITING (in-memory, per deploy instance — protects auth endpoints)
// =====================================================================

static RATE_BUCKETS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Vec<std::time::Instant>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// IP pour le rate limiting. Requête relayée par Netlify ET signée
/// (X-Nf-Sign valide) : IP visiteur transmise par Netlify — sinon tous les
/// visiteurs partageraient le compteur du nœud Netlify. Autrement : dernier
/// hop X-Forwarded-For (ajouté par l'edge Railway, donc fiable) ou pair TCP.
/// Le premier hop XFF, fourni par le client, n'est jamais utilisé.
fn client_ip(req: &HttpRequest, state: &web::Data<AppState>) -> String {
    if netlify_signature_valid(req, state.config.proxy_signature_secret.as_deref()) {
        if let Some(ip) = netlify_client_ip(req) {
            return ip;
        }
    }
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| req.peer_addr().map(|a| a.ip().to_string()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// Claims du JWS signé par Netlify pour les proxys `signed = "..."`.
#[derive(serde::Deserialize)]
struct NetlifySignClaims {
    #[allow(dead_code)]
    iss: String,
}

/// Vrai si la requête porte un X-Nf-Sign HS256 valide (secret partagé,
/// émetteur `netlify`, non expiré) : elle vient bien du proxy Netlify, donc
/// X-Nf-Client-Connection-Ip n'a pas pu être forgé par le client.
fn netlify_signature_valid(req: &HttpRequest, secret: Option<&str>) -> bool {
    let (Some(secret), Some(token)) = (
        secret,
        req.headers().get("x-nf-sign").and_then(|v| v.to_str().ok()),
    ) else {
        return false;
    };
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    v.set_issuer(&["netlify"]);
    v.set_required_spec_claims(&["exp", "iss"]);
    jsonwebtoken::decode::<NetlifySignClaims>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(secret.as_bytes()),
        &v,
    )
    .is_ok()
}

/// IP de l'émetteur de la connexion vue par l'edge Railway : première IP
/// publique de la chaîne XFF, sinon pair TCP. Derrière le proxy Netlify
/// (`/api/*` → Railway), c'est l'IP du nœud Netlify (ex. Francfort), pas
/// celle du visiteur.
fn edge_ip(req: &HttpRequest) -> String {
    req.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').map(|p| p.trim()).find(|p| geo::is_public_ip(p)))
        .map(|s| s.to_string())
        .or_else(|| {
            req.peer_addr()
                .map(|a| a.ip().to_string())
                .filter(|s| geo::is_public_ip(s))
        })
        .unwrap_or_default()
}

/// IP réelle du visiteur transmise par Netlify lorsqu'il proxifie la requête
/// (seul en-tête client-IP garanti par Netlify). Falsifiable par un appel
/// direct à Railway : la géoloc l'utilise tel quel (simple statistique), le
/// rate limiting seulement si la signature Netlify est valide (`client_ip`).
fn netlify_client_ip(req: &HttpRequest) -> Option<String> {
    req.headers()
        .get("x-nf-client-connection-ip")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| geo::is_public_ip(s))
}

/// Géolocalise la requête et rend le `ip_hash` à stocker sur l'événement.
/// IP visiteur : X-Nf-Client-Connection-Ip > XFF > pair TCP. Quand la
/// requête passe par Netlify, l'IP du nœud proxy est marquée comme telle
/// pour l'exclure des statistiques (y compris des événements historiques
/// enregistrés avant ce correctif, qui portent son hash).
fn track_geo(req: &HttpRequest, state: &web::Data<AppState>) -> Option<String> {
    let pool = state.db.pool.clone();
    let salt = state.config.jwt_secret.clone();
    let edge = edge_ip(req);
    match netlify_client_ip(req) {
        Some(client) => {
            if !edge.is_empty() && edge != client {
                geo::mark_proxy(pool.clone(), salt.clone(), &edge);
            }
            geo::track(pool, salt, &client)
        }
        None => geo::track(pool, salt, &edge),
    }
}

/// E-mails are case-insensitive in practice; compare normalized everywhere.
fn norm_email(s: &str) -> String {
    s.trim().to_lowercase()
}

/// Niveaux scolaires acceptés (partagé inscription/profil/OAuth).
const GRADES: &[&str] = &[
    "CE1", "CE2", "CM1", "CM2", "6e", "5e", "4e", "3e", "2nde", "1re", "Terminale",
];

/// First-touch acquisition (UTM > referrer > direct) + rattachement des
/// pages vues anonymes du navigateur au compte fraîchement créé.
/// Utilisé par l'inscription classique et OAuth.
async fn apply_signup_attribution(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    attr: &crate::models::user::SignupAttribution,
) {
    let ref_domain = attr.referrer.as_deref().and_then(referrer_domain);
    let source = attr
        .utm_source
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or_else(|| ref_domain.clone())
        .unwrap_or_else(|| "direct".to_string());
    let _ = sqlx::query(
        "UPDATE users SET acq_source = $2, acq_medium = $3, acq_campaign = $4, \
         acq_referrer = $5 WHERE id = $1",
    )
    .bind(user_id)
    .bind(source)
    .bind(attr.utm_medium.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()))
    .bind(attr.utm_campaign.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()))
    .bind(ref_domain)
    .execute(pool)
    .await;
    if let Some(vid) = attr
        .visitor_id
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 64)
    {
        let _ = sqlx::query(
            "UPDATE page_views SET user_id = $1 WHERE visitor_id = $2 AND user_id IS NULL",
        )
        .bind(user_id)
        .bind(vid)
        .execute(pool)
        .await;
    }
}

/// Sliding-window limiter. Returns Err(429) once `max` hits inside `window`.
fn rate_limit(key: &str, max: usize, window: std::time::Duration) -> Result<()> {
    let now = std::time::Instant::now();
    let mut map = RATE_BUCKETS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let hits = map.entry(key.to_string()).or_default();
    hits.retain(|t| now.duration_since(*t) < window);
    if hits.len() >= max {
        return Err(AppError::RateLimited(
            "Trop de tentatives. Réessayez dans quelques minutes.".to_string(),
        ));
    }
    hits.push(now);
    // Prevent unbounded growth of stale keys.
    if map.len() > 10_000 {
        map.retain(|_, v| v.last().is_some_and(|t| now.duration_since(*t) < window));
    }
    Ok(())
}

/// Host part of a referrer URL, lowercased and stripped of "www.".
/// Returns None for empty/malformed values and same-site referrers.
fn referrer_domain(referrer: &str) -> Option<String> {
    let r = referrer.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("direct") {
        return None;
    }
    let no_scheme = r.split_once("://").map(|(_, rest)| rest).unwrap_or(r);
    let host = no_scheme
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    if host.is_empty() || !host.contains('.') || host.ends_with("eliterama.fr") {
        return None;
    }
    Some(host)
}

/// Coarse device/browser/OS parsing from the User-Agent header
/// (no external dependency — good enough for analytics).
fn parse_user_agent(ua: &str) -> (String, String, String) {
    let l = ua.to_lowercase();
    let device = if l.contains("ipad") || l.contains("tablet") {
        "tablet"
    } else if l.contains("mobile") || l.contains("iphone") || l.contains("android") {
        "mobile"
    } else {
        "desktop"
    };
    let os = if l.contains("android") {
        "Android"
    } else if l.contains("iphone") || l.contains("ipad") {
        "iOS"
    } else if l.contains("windows") {
        "Windows"
    } else if l.contains("mac os") || l.contains("macintosh") {
        "macOS"
    } else if l.contains("linux") {
        "Linux"
    } else {
        "Autre"
    };
    let browser = if l.contains("edg/") || l.contains("edgios") {
        "Edge"
    } else if l.contains("opr/") || l.contains("opera") {
        "Opera"
    } else if l.contains("samsungbrowser") {
        "Samsung Internet"
    } else if l.contains("firefox") || l.contains("fxios") {
        "Firefox"
    } else if l.contains("chrome") || l.contains("crios") {
        "Chrome"
    } else if l.contains("safari") {
        "Safari"
    } else {
        "Autre"
    };
    (device.to_string(), browser.to_string(), os.to_string())
}

// =====================================================================
// AUTH
// =====================================================================
pub mod auth {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct TokenRequest {
        pub token: String,
    }

    #[derive(Deserialize)]
    pub struct EmailRequest {
        pub email: String,
    }

    #[derive(Deserialize)]
    pub struct ResetPasswordRequest {
        pub token: String,
        pub new_password: String,
    }

    #[derive(Deserialize)]
    pub struct ChangePasswordRequest {
        pub current_password: String,
        pub new_password: String,
    }

    /// Create a time-limited auth token (verify_email | password_reset)
    async fn create_auth_token(
        state: &web::Data<AppState>,
        user_id: Uuid,
        kind: &str,
        ttl_hours: i64,
    ) -> Result<String> {
        let token = Uuid::new_v4().to_string().replace('-', "");
        sqlx::query(
            "INSERT INTO auth_tokens (user_id, token, kind, expires_at) \
             VALUES ($1, $2, $3, CURRENT_TIMESTAMP + make_interval(hours => $4))",
        )
        .bind(user_id)
        .bind(&token)
        .bind(kind)
        .bind(ttl_hours as i32)
        .execute(&state.db.pool)
        .await?;
        Ok(token)
    }

    /// Consume a token: returns the user_id if valid and unused
    async fn consume_auth_token(
        state: &web::Data<AppState>,
        token: &str,
        kind: &str,
    ) -> Result<Uuid> {
        let row = sqlx::query_as::<_, (Uuid,)>(
            "SELECT user_id FROM auth_tokens \
             WHERE token = $1 AND kind = $2 AND used = false AND expires_at > CURRENT_TIMESTAMP",
        )
        .bind(token)
        .bind(kind)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::Validation("Token invalide ou expiré".to_string()))?;

        sqlx::query("UPDATE auth_tokens SET used = true WHERE token = $1")
            .bind(token)
            .execute(&state.db.pool)
            .await?;

        Ok(row.0)
    }

    async fn send_verification_email(state: &web::Data<AppState>, user: &User) -> Result<()> {
        let token = create_auth_token(state, user.id, "verify_email", 48).await?;
        let link = format!("{}/verify-email?token={}", state.config.frontend_url, token);
        let body = format!(
            "Bonjour {},\n\nBienvenue sur ELITERAMA !\n\n\
             Cliquez sur ce lien pour vérifier votre adresse email :\n{}\n\n\
             Ce lien est valable 48 heures.\n\nL'équipe ELITERAMA",
            user.first_name.as_deref().unwrap_or(&user.username),
            link
        );
        crate::utils::mail::send_email(&user.email, "Vérifiez votre compte ELITERAMA", &body).await
    }

    async fn send_reset_email(state: &web::Data<AppState>, user: &User) -> Result<()> {
        let token = create_auth_token(state, user.id, "password_reset", 2).await?;
        let link = format!("{}/reset-password?token={}", state.config.frontend_url, token);
        let body = format!(
            "Bonjour {},\n\nUne demande de réinitialisation de mot de passe a été faite pour votre compte ELITERAMA.\n\n\
             Cliquez sur ce lien pour choisir un nouveau mot de passe :\n{}\n\n\
             Ce lien est valable 2 heures. Si vous n'êtes pas à l'origine de cette demande, ignorez cet email.\n\n\
             L'équipe ELITERAMA",
            user.first_name.as_deref().unwrap_or(&user.username),
            link
        );
        crate::utils::mail::send_email(&user.email, "Réinitialisation de votre mot de passe ELITERAMA", &body).await
    }

    pub async fn register(
        req: web::Json<CreateUserRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        rate_limit(
            &format!("register:{}", client_ip(&http_req, &state)),
            5,
            std::time::Duration::from_secs(3600),
        )?;
        if req.password.len() < 8 {
            return Err(AppError::Validation(
                "Mot de passe trop court (8 caractères minimum)".to_string(),
            ));
        }
        if !req.email.contains('@') || req.email.len() > 254 {
            return Err(AppError::Validation("Email invalide".to_string()));
        }
        if req.username.trim().is_empty() || req.username.len() > 50 {
            return Err(AppError::Validation(
                "Nom d'utilisateur invalide (50 caractères max)".to_string(),
            ));
        }
        let password_hash = bcrypt::hash(&req.password, bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))?;

        let row = sqlx::query_as::<_, User>(
            r#"INSERT INTO users (email, username, password_hash, first_name, last_name, grade_level)
               VALUES ($1, $2, $3, $4, $5, $6)
               RETURNING *"#,
        )
        .bind(norm_email(&req.email))
        .bind(&req.username)
        .bind(&password_hash)
        .bind(&req.first_name)
        .bind(&req.last_name)
        .bind(&req.grade_level)
        .fetch_one(&state.db.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Validation("Email ou nom d'utilisateur déjà utilisé".to_string())
            }
            other => AppError::Database(other),
        })?;

        // Send verification email (non-fatal if it fails in dev)
        if let Err(e) = send_verification_email(&state, &row).await {
            log::warn!("Verification email failed for {}: {}", row.email, e);
        }

        // Track the signup for the admin dashboard
        let _ = sqlx::query(
            "UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = $1",
        )
        .bind(row.id)
        .execute(&state.db.pool)
        .await;
        let _ = sqlx::query(
            "INSERT INTO auth_events (user_id, kind, ip_hash) VALUES ($1, 'register', $2)",
        )
        .bind(row.id)
        .bind(track_geo(&http_req, &state))
        .execute(&state.db.pool)
        .await;

        // Signup attribution: first-touch source (UTM > referrer > direct)
        // + link the anonymous page views of this browser to the account.
        if let Some(attr) = &req.attribution {
            apply_signup_attribution(&state.db.pool, row.id, attr).await;
        }

        let token = jwt::create_token(row.id, &row.email, &row.role, &state.config.jwt_secret)?;

        Ok(HttpResponse::Created().json(AuthResponse {
            user: UserResponse::from(row.clone()),
            token,
            expires_in: 86400,
        }))
    }

    pub async fn verify_email(
        req: web::Json<TokenRequest>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user_id = consume_auth_token(&state, &req.token, "verify_email").await?;
        sqlx::query("UPDATE users SET email_verified = true, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
            .bind(user_id)
            .execute(&state.db.pool)
            .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({"verified": true})))
    }

    pub async fn resend_verification(
        req: web::Json<EmailRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        rate_limit(
            &format!("mail:{}", client_ip(&http_req, &state)),
            5,
            std::time::Duration::from_secs(3600),
        )?;
        let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE LOWER(email) = $1")
            .bind(norm_email(&req.email))
            .fetch_optional(&state.db.pool)
            .await?;
        if let Some(user) = user {
            if !user.email_verified {
                // Réponse identique quel que soit le résultat (anti-énumération,
                // y compris en cas de panne SMTP).
                if let Err(e) = send_verification_email(&state, &user).await {
                    log::warn!("Verification email failed for {}: {}", user.email, e);
                }
            }
        }
        Ok(HttpResponse::Ok().json(serde_json::json!({"sent": true})))
    }

    pub async fn forgot_password(
        req: web::Json<EmailRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        rate_limit(
            &format!("mail:{}", client_ip(&http_req, &state)),
            5,
            std::time::Duration::from_secs(3600),
        )?;
        let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE LOWER(email) = $1")
            .bind(norm_email(&req.email))
            .fetch_optional(&state.db.pool)
            .await?;
        if let Some(user) = user {
            if let Err(e) = send_reset_email(&state, &user).await {
                log::warn!("Reset email failed for {}: {}", user.email, e);
            }
        }
        Ok(HttpResponse::Ok().json(serde_json::json!({"sent": true})))
    }

    pub async fn reset_password(
        req: web::Json<ResetPasswordRequest>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        if req.new_password.len() < 8 {
            return Err(AppError::Validation("Mot de passe trop court (8 caractères minimum)".to_string()));
        }
        let user_id = consume_auth_token(&state, &req.token, "password_reset").await?;
        let password_hash = bcrypt::hash(&req.new_password, bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))?;
        sqlx::query("UPDATE users SET password_hash = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
            .bind(user_id)
            .bind(&password_hash)
            .execute(&state.db.pool)
            .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({"reset": true})))
    }

    pub async fn change_password(
        req: web::Json<ChangePasswordRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let valid = bcrypt::verify(&req.current_password, &user.password_hash)
            .map_err(|e| AppError::Internal(format!("Password verification failed: {}", e)))?;
        if !valid {
            return Err(AppError::Auth("Mot de passe actuel incorrect".to_string()));
        }
        if req.new_password.len() < 8 {
            return Err(AppError::Validation("Mot de passe trop court (8 caractères minimum)".to_string()));
        }
        let password_hash = bcrypt::hash(&req.new_password, bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))?;
        sqlx::query("UPDATE users SET password_hash = $2, updated_at = CURRENT_TIMESTAMP WHERE id = $1")
            .bind(user.id)
            .bind(&password_hash)
            .execute(&state.db.pool)
            .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({"changed": true})))
    }

    pub async fn login(
        req: web::Json<LoginRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        // Brute-force protection: per-IP sliding window…
        rate_limit(
            &format!("login:{}", client_ip(&http_req, &state)),
            20,
            std::time::Duration::from_secs(900),
        )?;

        let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE LOWER(email) = $1")
            .bind(norm_email(&req.email))
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::Auth("Identifiants incorrects".to_string()))?;

        // …and per-account lockout after repeated failures (distributed safe).
        let recent_failures = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM auth_events WHERE user_id = $1 AND kind = 'login_failed' \
             AND created_at > NOW() - INTERVAL '15 minutes'",
        )
        .bind(user.id)
        .fetch_one(&state.db.pool)
        .await?;
        if recent_failures >= 10 {
            return Err(AppError::RateLimited(
                "Compte temporairement verrouillé (trop d'échecs). Réessayez dans 15 minutes."
                    .to_string(),
            ));
        }

        let ip_hash = track_geo(&http_req, &state);

        let valid = bcrypt::verify(&req.password, &user.password_hash)
            .map_err(|e| AppError::Internal(format!("Password verification failed: {}", e)))?;

        if !valid || !user.is_active {
            let _ = sqlx::query(
                "INSERT INTO auth_events (user_id, kind, ip_hash) VALUES ($1, 'login_failed', $2)",
            )
            .bind(user.id)
            .bind(&ip_hash)
            .execute(&state.db.pool)
            .await;
            return Err(AppError::Auth("Identifiants incorrects".to_string()));
        }

        // Track the connection for the admin dashboard
        let _ = sqlx::query(
            "UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = $1",
        )
        .bind(user.id)
        .execute(&state.db.pool)
        .await;
        let _ = sqlx::query("INSERT INTO auth_events (user_id, kind, ip_hash) VALUES ($1, 'login', $2)")
            .bind(user.id)
            .bind(&ip_hash)
            .execute(&state.db.pool)
            .await;

        let token = jwt::create_token(user.id, &user.email, &user.role, &state.config.jwt_secret)?;

        Ok(HttpResponse::Ok().json(AuthResponse {
            user: UserResponse::from(user),
            token,
            expires_in: 86400,
        }))
    }

    pub async fn get_current_user(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        Ok(HttpResponse::Ok().json(UserResponse::from(user)))
    }

    pub async fn refresh_token(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let token = jwt::create_token(user.id, &user.email, &user.role, &state.config.jwt_secret)?;
        Ok(HttpResponse::Ok().json(serde_json::json!({
            "token": token,
            "expires_in": 86400,
        })))
    }

    #[derive(Debug, Deserialize)]
    pub struct UpdateProfileRequest {
        pub first_name: Option<String>,
        pub last_name: Option<String>,
        pub grade_level: Option<String>,
    }

    /// PUT /auth/me — mise à jour du profil (prénom, nom, niveau scolaire).
    pub async fn update_profile(
        req: web::Json<UpdateProfileRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let clean = |s: &Option<String>| -> Option<String> {
            s.as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= 100)
                .map(|v| v.to_string())
        };
        let first_name = clean(&req.first_name);
        let last_name = clean(&req.last_name);
        let grade_level = clean(&req.grade_level).filter(|g| GRADES.contains(&g.as_str()));

        let updated = sqlx::query_as::<_, User>(
            "UPDATE users SET
                first_name = COALESCE($2, first_name),
                last_name = COALESCE($3, last_name),
                grade_level = COALESCE($4, grade_level),
                updated_at = CURRENT_TIMESTAMP
             WHERE id = $1 RETURNING *",
        )
        .bind(user.id)
        .bind(first_name)
        .bind(last_name)
        .bind(grade_level)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(UserResponse::from(updated)))
    }

    #[derive(Debug, Deserialize)]
    pub struct UpdateAvatarRequest {
        /// Data URI image (`data:image/...;base64,...`) ou null pour supprimer.
        pub avatar_url: Option<String>,
    }

    /// PUT /auth/me/avatar — photo de profil (data URI ≤ ~150 Ko encodé).
    pub async fn update_avatar(
        req: web::Json<UpdateAvatarRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let avatar = req.avatar_url.as_deref().map(str::trim).filter(|s| !s.is_empty());
        if let Some(uri) = avatar {
            let ok = uri.len() <= 200_000
                && (uri.starts_with("data:image/jpeg;base64,")
                    || uri.starts_with("data:image/png;base64,")
                    || uri.starts_with("data:image/webp;base64,"));
            if !ok {
                return Err(AppError::Validation(
                    "Image invalide (JPEG/PNG/WebP ≤ 150 Ko attendu)".to_string(),
                ));
            }
        }
        let updated = sqlx::query_as::<_, User>(
            "UPDATE users SET avatar_url = $2, updated_at = CURRENT_TIMESTAMP \
             WHERE id = $1 RETURNING *",
        )
        .bind(user.id)
        .bind(avatar)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(UserResponse::from(updated)))
    }

    /// PUT /auth/me/preferences — merge superficiel des préférences UI
    /// (thème, langue, notifications). Seules les clés connues, validées,
    /// sont persistées.
    pub async fn update_preferences(
        req: web::Json<serde_json::Value>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let mut patch = serde_json::Map::new();
        if let Some(t) = req.get("theme").and_then(|v| v.as_str()) {
            if ["clair", "sombre", "systeme"].contains(&t) {
                patch.insert("theme".into(), t.into());
            }
        }
        if let Some(l) = req.get("language").and_then(|v| v.as_str()) {
            if ["fr", "en", "es"].contains(&l) {
                patch.insert("language".into(), l.into());
            }
        }
        if let Some(n) = req.get("notifications").and_then(|v| v.as_object()) {
            let mut notif = serde_json::Map::new();
            for (k, v) in n {
                if v.is_boolean() {
                    notif.insert(k.clone(), v.clone());
                }
            }
            patch.insert("notifications".into(), serde_json::Value::Object(notif));
        }
        if patch.is_empty() {
            return Err(AppError::Validation("Aucune préférence valide".to_string()));
        }
        let updated = sqlx::query_as::<_, User>(
            "UPDATE users SET preferences = preferences || $2::jsonb,
                              updated_at = CURRENT_TIMESTAMP
             WHERE id = $1 RETURNING *",
        )
        .bind(user.id)
        .bind(serde_json::Value::Object(patch))
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(UserResponse::from(updated)))
    }

    /// POST /auth/me/reset-progress — efface les données d'apprentissage
    /// (progression, tentatives d'exercices et d'épreuves, cartes SRS).
    /// Irréversible — le client demande confirmation avant d'appeler.
    pub async fn reset_progress(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let pool = &state.db.pool;
        let mut tx = pool.begin().await?;
        for table in [
            "exercise_attempts",
            "exam_attempts",
            "srs_items",
            "user_progress",
        ] {
            sqlx::query(&format!("DELETE FROM {} WHERE user_id = $1", table))
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({ "reset": true })))
    }
}

// =====================================================================
// OAUTH (Google / Microsoft)
// =====================================================================
pub mod oauth {
    use super::*;
    use crate::oauth::{self as op, Provider};
    use serde::Deserialize;

    /// GET /auth/oauth/providers — providers activés côté serveur.
    /// Le frontend n'affiche que les boutons réellement fonctionnels
    /// (credentials présentes), aucun faux bouton grisé.
    pub async fn providers(state: web::Data<AppState>) -> Result<impl Responder> {
        let list: Vec<&str> = [Provider::Google, Provider::Microsoft]
            .into_iter()
            .filter(|p| p.is_enabled(&state.config))
            .map(|p| p.as_str())
            .collect();
        Ok(HttpResponse::Ok().json(serde_json::json!({ "providers": list })))
    }

    #[derive(Debug, Deserialize)]
    pub struct StartQuery {
        pub grade: Option<String>,
    }

    /// GET /auth/oauth/{provider}/start — 302 vers le consentement du
    /// provider (state JWT signé, 10 min, embarque le niveau choisi).
    pub async fn start(
        path: web::Path<String>,
        query: web::Query<StartQuery>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let provider = Provider::from_str(&path.into_inner())
            .ok_or_else(|| AppError::NotFound("Provider OAuth".to_string()))?;
        if !provider.is_enabled(&state.config) {
            return Err(AppError::Validation(format!(
                "Connexion {} non disponible",
                provider.as_str()
            )));
        }
        rate_limit(
            &format!("oauth_start:{}", client_ip(&http_req, &state)),
            30,
            std::time::Duration::from_secs(600),
        )?;
        let grade = query
            .grade
            .as_deref()
            .filter(|g| GRADES.contains(g))
            .map(|g| g.to_string());
        let oauth_state = op::sign_state(provider, grade, &state.config.jwt_secret)?;
        let url = provider.authorize_url(&state.config, &oauth_state)?;
        Ok(HttpResponse::Found()
            .insert_header(("Location", url))
            .finish())
    }

    #[derive(Debug, Deserialize)]
    pub struct ExchangeRequest {
        pub code: String,
        pub state: String,
        pub attribution: Option<crate::models::user::SignupAttribution>,
    }

    /// POST /auth/oauth/{provider} — échange `code`+`state` contre une
    /// session ELITERAMA. Trouve ou crée le compte :
    ///   1. lien OAuth (provider, sub) existant → login
    ///   2. même email vérifié par le provider → liaison + login
    ///   3. sinon → création du compte (email déjà vérifiée)
    /// Retourne AuthResponse + `new_user` (le client demande alors le
    /// niveau scolaire s'il n'a pas été fourni au départ).
    pub async fn exchange(
        path: web::Path<String>,
        req: web::Json<ExchangeRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let provider = Provider::from_str(&path.into_inner())
            .ok_or_else(|| AppError::NotFound("Provider OAuth".to_string()))?;
        if !provider.is_enabled(&state.config) {
            return Err(AppError::Validation(format!(
                "Connexion {} non disponible",
                provider.as_str()
            )));
        }
        rate_limit(
            &format!("oauth:{}", client_ip(&http_req, &state)),
            20,
            std::time::Duration::from_secs(900),
        )?;

        let oauth_state = op::verify_state(&req.state, provider, &state.config.jwt_secret)?;
        let profile = provider.fetch_profile(&state.config, &req.code).await?;
        if !profile.email_verified {
            return Err(AppError::Auth(
                "Adresse e-mail non vérifiée par le provider".to_string(),
            ));
        }
        let email = norm_email(&profile.email);
        if !email.contains('@') || email.len() > 254 {
            return Err(AppError::Auth("E-mail provider invalide".to_string()));
        }

        let pool = &state.db.pool;
        let ip_hash = track_geo(&http_req, &state);

        let mut new_user = false;
        // 1) Lien OAuth existant ?
        let user = if let Some(u) = sqlx::query_as::<_, User>(
            "SELECT u.* FROM users u \
             JOIN user_oauth_accounts oa ON oa.user_id = u.id \
             WHERE oa.provider = $1 AND oa.provider_sub = $2",
        )
        .bind(provider.as_str())
        .bind(&profile.sub)
        .fetch_optional(pool)
        .await?
        {
            u
        // 2) Compte existant au même email (prouvé par le provider) → liaison.
        } else if let Some(u) = sqlx::query_as::<_, User>(
            "SELECT * FROM users WHERE LOWER(email) = $1",
        )
        .bind(&email)
        .fetch_optional(pool)
        .await?
        {
            link_account(pool, u.id, provider, &profile.sub, &email).await;
            u
        // 3) Nouveau compte.
        } else {
            match create_oauth_user(pool, &email, &profile, oauth_state.grade.as_deref()).await {
                Ok(u) => {
                    new_user = true;
                    link_account(pool, u.id, provider, &profile.sub, &email).await;
                    u
                }
                // Course concurrente : un compte vient d'être créé avec cet
                // email — on s'y rattache plutôt que d'échouer.
                Err(AppError::Validation(_)) => {
                    let u = sqlx::query_as::<_, User>(
                        "SELECT * FROM users WHERE LOWER(email) = $1",
                    )
                    .bind(&email)
                    .fetch_optional(pool)
                    .await?
                    .ok_or_else(|| {
                        AppError::Internal("OAuth signup race lost".to_string())
                    })?;
                    link_account(pool, u.id, provider, &profile.sub, &email).await;
                    u
                }
                Err(e) => return Err(e),
            }
        };

        if !user.is_active {
            return Err(AppError::Auth("Compte désactivé".to_string()));
        }

        let _ = sqlx::query(
            "UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = $1",
        )
        .bind(user.id)
        .execute(pool)
        .await;
        let _ = sqlx::query(
            "INSERT INTO auth_events (user_id, kind, ip_hash) VALUES ($1, $2, $3)",
        )
        .bind(user.id)
        .bind(if new_user { "register" } else { "login" })
        .bind(&ip_hash)
        .execute(pool)
        .await;

        if new_user {
            if let Some(attr) = &req.attribution {
                apply_signup_attribution(pool, user.id, attr).await;
            }
        }

        let token = jwt::create_token(user.id, &user.email, &user.role, &state.config.jwt_secret)?;
        Ok(HttpResponse::Ok().json(serde_json::json!({
            "user": UserResponse::from(user),
            "token": token,
            "expires_in": 86400,
            "new_user": new_user,
        })))
    }

    /// Enregistre le lien (provider, sub) → user. Tolérant : le fallback
    /// par email reste possible même si l'insert échoue.
    async fn link_account(
        pool: &sqlx::PgPool,
        user_id: Uuid,
        provider: Provider,
        sub: &str,
        email: &str,
    ) {
        let _ = sqlx::query(
            "INSERT INTO user_oauth_accounts (user_id, provider, provider_sub, email) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (provider, provider_sub) DO NOTHING",
        )
        .bind(user_id)
        .bind(provider.as_str())
        .bind(sub)
        .bind(email)
        .execute(pool)
        .await;
    }

    /// Crée le compte d'un nouvel utilisateur OAuth : e-mail déjà vérifié
    /// par le provider, mot de passe aléatoire inutilisable (réinitialisable
    /// via « mot de passe oublié »), username unique dérivé de l'email.
    async fn create_oauth_user(
        pool: &sqlx::PgPool,
        email: &str,
        profile: &op::OAuthProfile,
        grade: Option<&str>,
    ) -> Result<User> {
        let username = unique_username(pool, email).await;
        let password_hash = bcrypt::hash(Uuid::new_v4().to_string(), bcrypt::DEFAULT_COST)
            .map_err(|e| AppError::Internal(format!("Password hashing failed: {}", e)))?;
        let grade = grade.filter(|g| GRADES.contains(g)).unwrap_or("6e");
        sqlx::query_as::<_, User>(
            "INSERT INTO users \
                (email, username, password_hash, first_name, last_name, grade_level, email_verified) \
             VALUES ($1, $2, $3, $4, $5, $6, true) RETURNING *",
        )
        .bind(email)
        .bind(&username)
        .bind(&password_hash)
        .bind(&profile.first_name)
        .bind(&profile.last_name)
        .bind(grade)
        .fetch_one(pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Validation("Email déjà utilisé".to_string())
            }
            other => AppError::Database(other),
        })
    }

    /// Username unique dérivé de la partie locale de l'email
    /// (suffixe hex court en cas de collision).
    async fn unique_username(pool: &sqlx::PgPool, email: &str) -> String {
        let base: String = email
            .split('@')
            .next()
            .unwrap_or("user")
            .chars()
            .map(|c| c.to_ascii_lowercase())
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(30)
            .collect();
        let base = if base.is_empty() { "user".to_string() } else { base };
        for attempt in 0..6 {
            let candidate = if attempt == 0 {
                base.clone()
            } else {
                let suffix = Uuid::new_v4().simple().to_string();
                format!("{}.{}", base, &suffix[..6])
            };
            let taken = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)",
            )
            .bind(&candidate)
            .fetch_one(pool)
            .await
            .unwrap_or(true);
            if !taken {
                return candidate;
            }
        }
        format!("{}.{}", base, Uuid::new_v4().simple())
    }
}

// =====================================================================
// SUBJECTS
// =====================================================================
pub mod subjects {
    use super::*;

    pub async fn list_subjects(state: web::Data<AppState>) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, Subject>("SELECT * FROM subjects ORDER BY name")
            .fetch_all(&state.db.pool)
            .await?;
        Ok(HttpResponse::Ok().json(
            rows.into_iter().map(SubjectResponse::from).collect::<Vec<_>>(),
        ))
    }

    pub async fn create_subject(
        req: web::Json<CreateSubjectRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, Subject>(
            r#"INSERT INTO subjects (subject_id, name, description, grade_level,
                   official_curriculum, eliterama_deepening, higher_education_bridge)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               RETURNING *"#,
        )
        .bind(&req.subject_id)
        .bind(&req.name)
        .bind(&req.description)
        .bind(&req.grade_level)
        .bind(&req.official_curriculum)
        .bind(&req.eliterama_deepening)
        .bind(&req.higher_education_bridge)
        .fetch_one(&state.db.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
                AppError::Validation("Subject already exists for this grade level".to_string())
            }
            other => AppError::Database(other),
        })?;

        Ok(HttpResponse::Created().json(SubjectResponse::from(row)))
    }

    pub async fn get_subject(
        id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let row = sqlx::query_as::<_, Subject>("SELECT * FROM subjects WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Subject {}", id)))?;
        Ok(HttpResponse::Ok().json(SubjectResponse::from(row)))
    }

    pub async fn update_subject(
        id: web::Path<Uuid>,
        req: web::Json<UpdateSubjectRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, Subject>(
            r#"UPDATE subjects SET
                   name = COALESCE($2, name),
                   description = COALESCE($3, description),
                   official_curriculum = COALESCE($4, official_curriculum),
                   eliterama_deepening = COALESCE($5, eliterama_deepening),
                   higher_education_bridge = COALESCE($6, higher_education_bridge)
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(*id)
        .bind(&req.name)
        .bind(&req.description)
        .bind(&req.official_curriculum)
        .bind(&req.eliterama_deepening)
        .bind(&req.higher_education_bridge)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Subject {}", id)))?;
        Ok(HttpResponse::Ok().json(SubjectResponse::from(row)))
    }

    pub async fn delete_subject(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let result = sqlx::query("DELETE FROM subjects WHERE id = $1")
            .bind(*id)
            .execute(&state.db.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("Subject {}", id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }

    pub async fn get_subjects_by_grade(
        grade_level: web::Path<String>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, Subject>(
            "SELECT * FROM subjects WHERE grade_level ILIKE $1 ORDER BY name",
        )
        .bind(format!("%{}%", grade_level))
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(
            rows.into_iter().map(SubjectResponse::from).collect::<Vec<_>>(),
        ))
    }
}

// =====================================================================
// MODULES
// =====================================================================
pub mod modules {
    use super::*;

    pub async fn list_modules(state: web::Data<AppState>) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, LearningModule>(
            "SELECT * FROM learning_modules ORDER BY created_at DESC",
        )
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(
            rows.into_iter().map(LearningModuleResponse::from).collect::<Vec<_>>(),
        ))
    }

    pub async fn create_module(
        req: web::Json<CreateLearningModuleRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, LearningModule>(
            r#"INSERT INTO learning_modules (subject_id, module_code, title, description,
                   content_type, track, difficulty_level, estimated_hours, prerequisites,
                   learning_objectives, content_path, content)
               VALUES ($1, $2, $3, $4, $5, COALESCE($6, 'official'), $7, $8, $9, $10, $11, $12)
               RETURNING *"#,
        )
        .bind(req.subject_id)
        .bind(&req.module_code)
        .bind(&req.title)
        .bind(&req.description)
        .bind(&req.content_type)
        .bind(&req.track)
        .bind(req.difficulty_level)
        .bind(req.estimated_hours.unwrap_or(1))
        .bind(&req.prerequisites)
        .bind(&req.learning_objectives)
        .bind(&req.content_path)
        .bind(&req.content)
        .fetch_one(&state.db.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db_err) if db_err.is_foreign_key_violation() => {
                AppError::Validation("Subject not found".to_string())
            }
            other => AppError::Database(other),
        })?;

        Ok(HttpResponse::Created().json(LearningModuleResponse::from(row)))
    }

    pub async fn get_module(
        id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let row = sqlx::query_as::<_, LearningModule>("SELECT * FROM learning_modules WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Module {}", id)))?;
        Ok(HttpResponse::Ok().json(LearningModuleResponse::from(row)))
    }

    pub async fn update_module(
        id: web::Path<Uuid>,
        req: web::Json<UpdateLearningModuleRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, LearningModule>(
            r#"UPDATE learning_modules SET
                   title = COALESCE($2, title),
                   description = COALESCE($3, description),
                   content_type = COALESCE($4, content_type),
                   difficulty_level = COALESCE($5, difficulty_level),
                   estimated_hours = COALESCE($6, estimated_hours),
                   prerequisites = COALESCE($7, prerequisites),
                   learning_objectives = COALESCE($8, learning_objectives),
                   content_path = COALESCE($9, content_path),
                   track = COALESCE($10, track),
                   content = COALESCE($11, content),
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(*id)
        .bind(&req.title)
        .bind(&req.description)
        .bind(&req.content_type)
        .bind(req.difficulty_level)
        .bind(req.estimated_hours)
        .bind(&req.prerequisites)
        .bind(&req.learning_objectives)
        .bind(&req.content_path)
        .bind(&req.track)
        .bind(&req.content)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Module {}", id)))?;
        Ok(HttpResponse::Ok().json(LearningModuleResponse::from(row)))
    }

    pub async fn delete_module(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let result = sqlx::query("DELETE FROM learning_modules WHERE id = $1")
            .bind(*id)
            .execute(&state.db.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("Module {}", id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }

    pub async fn get_modules_by_subject(
        subject_id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, LearningModule>(
            "SELECT * FROM learning_modules WHERE subject_id = $1 ORDER BY difficulty_level, title",
        )
        .bind(*subject_id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(
            rows.into_iter().map(LearningModuleResponse::from).collect::<Vec<_>>(),
        ))
    }

    /// Public list of sourced media attached to a module (ordered).
    pub async fn get_module_media(
        id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, ModuleMedia>(
            "SELECT * FROM module_media WHERE module_id = $1 ORDER BY position, created_at",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    /// Attach a sourced media item to a module (idempotent on module_id+url).
    pub async fn upsert_module_media(
        id: web::Path<Uuid>,
        body: web::Json<UpsertModuleMediaRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let exists = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM learning_modules WHERE id = $1)",
        )
        .bind(*id)
        .fetch_one(&state.db.pool)
        .await?;
        if !exists {
            return Err(AppError::NotFound(format!("Module {}", id)));
        }
        let row = sqlx::query_as::<_, ModuleMedia>(
            r#"INSERT INTO module_media
               (module_id, media_type, title, caption, url, thumbnail_url,
                source_url, author, license, attribution, position, section_anchor)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
               ON CONFLICT (module_id, url) DO UPDATE SET
                 title = EXCLUDED.title, caption = EXCLUDED.caption,
                 thumbnail_url = EXCLUDED.thumbnail_url, source_url = EXCLUDED.source_url,
                 author = EXCLUDED.author, license = EXCLUDED.license,
                 attribution = EXCLUDED.attribution, position = EXCLUDED.position,
                 section_anchor = EXCLUDED.section_anchor
               RETURNING *"#,
        )
        .bind(*id)
        .bind(body.media_type.clone().unwrap_or_else(|| "image".into()))
        .bind(&body.title)
        .bind(&body.caption)
        .bind(&body.url)
        .bind(&body.thumbnail_url)
        .bind(&body.source_url)
        .bind(&body.author)
        .bind(&body.license)
        .bind(&body.attribution)
        .bind(body.position.unwrap_or(0))
        .bind(&body.section_anchor)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(row))
    }

    /// Remove a media item from a module.
    pub async fn delete_module_media(
        path: web::Path<(Uuid, Uuid)>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let (module_id, media_id) = path.into_inner();
        let result = sqlx::query(
            "DELETE FROM module_media WHERE id = $1 AND module_id = $2",
        )
        .bind(media_id)
        .bind(module_id)
        .execute(&state.db.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("Media {}", media_id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }
}

// =====================================================================
// PROGRESS
// =====================================================================
pub mod progress {
    use super::*;

    pub async fn get_user_progress(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, UserProgress>(
            "SELECT * FROM user_progress WHERE user_id = $1 ORDER BY last_accessed DESC",
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn get_subject_progress(
        subject_id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, UserProgress>(
            "SELECT * FROM user_progress WHERE user_id = $1 AND subject_id = $2",
        )
        .bind(user.id)
        .bind(*subject_id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn get_module_progress(
        module_id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let row = sqlx::query_as::<_, UserProgress>(
            "SELECT * FROM user_progress WHERE user_id = $1 AND module_id = $2",
        )
        .bind(user.id)
        .bind(*module_id)
        .fetch_optional(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(row))
    }

    pub async fn get_progress_dashboard(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        let subjects_progress = sqlx::query_as::<_, SubjectProgress>(
            r#"SELECT s.id AS subject_id, s.name AS subject_name,
                      COALESCE(cov.avg_all, 0) AS completion_percentage,
                      COALESCE(cov.avg_off, 0) AS official_completion,
                      COALESCE(cov.avg_eli, 0) AS eliterama_completion,
                      COALESCE(up_max.mastery, 'beginner') AS mastery_level,
                      COALESCE(ex.total, 0)::bigint AS total_exercises,
                      COALESCE(done.cnt, 0)::bigint AS completed_exercises,
                      COALESCE(done.avg_score, 0)::float8 AS average_score
               FROM subjects s
               -- Couverture réelle : meilleur score sur TOUS les exercices de la
               -- matière (les non tentés comptent 0), par filière.
               LEFT JOIN (
                   SELECT m.subject_id,
                          AVG(COALESCE(b.best, 0))::float8 AS avg_all,
                          AVG(COALESCE(b.best, 0)) FILTER (WHERE m.track = 'official')::float8 AS avg_off,
                          AVG(COALESCE(b.best, 0)) FILTER (WHERE m.track <> 'official')::float8 AS avg_eli
                   FROM exercises e
                   JOIN learning_modules m ON m.id = e.module_id
                   LEFT JOIN (
                       SELECT a.exercise_id, LEAST(GREATEST(MAX(a.score), 0), 100) AS best
                       FROM exercise_attempts a WHERE a.user_id = $1
                       GROUP BY a.exercise_id
                   ) b ON b.exercise_id = e.id
                   GROUP BY m.subject_id
               ) cov ON cov.subject_id = s.id
               LEFT JOIN (
                   SELECT subject_id,
                          CASE MAX(CASE mastery_level
                               WHEN 'expert' THEN 4 WHEN 'advanced' THEN 3
                               WHEN 'intermediate' THEN 2 ELSE 1 END)
                          WHEN 4 THEN 'expert' WHEN 3 THEN 'advanced'
                          WHEN 2 THEN 'intermediate' ELSE 'beginner' END AS mastery
                   FROM user_progress WHERE user_id = $1
                   GROUP BY subject_id
               ) up_max ON up_max.subject_id = s.id
               LEFT JOIN (
                   SELECT m.subject_id, COUNT(*) AS total
                   FROM exercises e JOIN learning_modules m ON m.id = e.module_id
                   GROUP BY m.subject_id
               ) ex ON ex.subject_id = s.id
               LEFT JOIN (
                   SELECT m.subject_id,
                          COUNT(*) AS cnt,
                          AVG(best.score)::float8 AS avg_score
                   FROM (
                       SELECT a.exercise_id, MAX(a.score) AS score
                       FROM exercise_attempts a WHERE a.user_id = $1
                       GROUP BY a.exercise_id
                       HAVING MAX(a.score) > 0
                   ) best
                   JOIN exercises e ON e.id = best.exercise_id
                   JOIN learning_modules m ON m.id = e.module_id
                   GROUP BY m.subject_id
               ) done ON done.subject_id = s.id
               GROUP BY s.id, s.name, cov.avg_all, cov.avg_off, cov.avg_eli,
                        up_max.mastery, ex.total, done.cnt, done.avg_score
               ORDER BY s.name"#,
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;

        // Activité des 7 derniers jours (tentatives + temps passé)
        let weekly_activity = sqlx::query_as::<_, DayActivity>(
            r#"SELECT TO_CHAR(d.day, 'Dy') AS day,
                      COALESCE(SUM(a.time_spent_seconds), 0)::bigint / 60 AS minutes,
                      COUNT(a.id)::bigint AS completed
               FROM generate_series(
                        CURRENT_DATE - INTERVAL '6 days',
                        CURRENT_DATE, INTERVAL '1 day') AS d(day)
               LEFT JOIN exercise_attempts a
                      ON a.user_id = $1 AND a.created_at::date = d.day
               GROUP BY d.day ORDER BY d.day"#,
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await
        .unwrap_or_default();

        // Série : jours consécutifs avec au moins une tentative
        let streak_days: i64 = sqlx::query_scalar(
            r#"WITH days AS (
                   SELECT DISTINCT created_at::date AS d FROM exercise_attempts
                   WHERE user_id = $1
               ), gaps AS (
                   SELECT d, d - (ROW_NUMBER() OVER (ORDER BY d))::int AS g FROM days
               )
               SELECT COUNT(*)::bigint FROM gaps
               WHERE g = (SELECT MAX(g) FROM gaps
                          WHERE d >= CURRENT_DATE - INTERVAL '1 day')"#,
        )
        .bind(user.id)
        .fetch_optional(&state.db.pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);

        // « Progression globale » = couverture des exercices de la classe de
        // l'élève (meilleur score par exercice, non tenté = 0), par filière.
        // Si la classe est vide/inconnue, on couvre tout le catalogue.
        let (overall, official, elite) = sqlx::query_as::<_, (f64, f64, f64)>(
            r#"SELECT COALESCE(AVG(COALESCE(b.best, 0)), 0)::float8,
                      COALESCE(AVG(COALESCE(b.best, 0)) FILTER (WHERE m.track = 'official'), 0)::float8,
                      COALESCE(AVG(COALESCE(b.best, 0)) FILTER (WHERE m.track <> 'official'), 0)::float8
               FROM exercises e
               JOIN learning_modules m ON m.id = e.module_id
               JOIN subjects s ON s.id = m.subject_id
               LEFT JOIN (
                   SELECT a.exercise_id, LEAST(GREATEST(MAX(a.score), 0), 100) AS best
                   FROM exercise_attempts a WHERE a.user_id = $1
                   GROUP BY a.exercise_id
               ) b ON b.exercise_id = e.id
               WHERE $2 = '' OR $2 = ANY(string_to_array(s.grade_level, '-'))"#,
        )
        .bind(user.id)
        .bind(&user.grade_level)
        .fetch_one(&state.db.pool)
        .await
        .unwrap_or((0.0, 0.0, 0.0));

        let mastery = if elite >= 80.0 {
            "expert"
        } else if elite >= 60.0 {
            "advanced"
        } else if elite >= 30.0 {
            "intermediate"
        } else {
            "beginner"
        };

        Ok(HttpResponse::Ok().json(ProgressDashboard {
            overall_completion: overall,
            official_completion: official,
            eliterama_completion: elite,
            subjects_progress,
            next_recommended_module: None,
            mastery_level: mastery.to_string(),
            weekly_activity,
            streak_days,
        }))
    }
}

// =====================================================================
// SRS (Spaced Repetition System)
// =====================================================================
pub mod srs {
    use super::*;
    use chrono::Utc;

    pub async fn get_due_items(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, SRSItem>(
            "SELECT * FROM srs_items WHERE user_id = $1 AND next_review <= CURRENT_TIMESTAMP ORDER BY next_review",
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn submit_review(
        req: web::Json<crate::models::srs::SRSReviewRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        if req.quality > 5 {
            return Err(AppError::Validation(
                "La qualité d'une révision doit être comprise entre 0 et 5.".to_string(),
            ));
        }

        let item = sqlx::query_as::<_, SRSItem>(
            "SELECT * FROM srs_items WHERE id = $1 AND user_id = $2",
        )
        .bind(req.item_id)
        .bind(user.id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("SRS item {}", req.item_id)))?;

        // Une carte non encore due ne peut pas être « farmée » pour gonfler son intervalle.
        if item.next_review > Utc::now() + chrono::Duration::seconds(60) {
            return Err(AppError::Validation(
                "Cette carte n'est pas encore à réviser.".to_string(),
            ));
        }

        let review_time = req.review_time.unwrap_or_else(Utc::now);
        let engine = SM2Engine::default();
        let result = engine.calculate_next_review(&item, req.quality, review_time);

        sqlx::query(
            "UPDATE srs_items SET ease_factor = $2, interval = $3, repetitions = $4, \
             next_review = $5, last_review = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP \
             WHERE id = $1",
        )
        .bind(item.id)
        .bind(result.new_ease_factor)
        .bind(result.new_interval)
        .bind(result.new_repetitions)
        .bind(result.next_review)
        .execute(&state.db.pool)
        .await?;

        Ok(HttpResponse::Ok().json(result))
    }

    pub async fn get_user_items(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, SRSItem>(
            "SELECT * FROM srs_items WHERE user_id = $1 ORDER BY next_review",
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn create_item(
        req: web::Json<crate::models::srs::CreateSRSItemRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let algorithm = req.algorithm.clone().unwrap_or_else(|| "sm2".to_string());
        let engine = SM2Engine::default();
        let item = engine.initialize_item(
            user.id,
            req.item_type.clone(),
            req.item_id,
            algorithm.clone(),
        );

        let row = sqlx::query_as::<_, SRSItem>(
            r#"INSERT INTO srs_items (id, user_id, item_type, item_id, algorithm,
                   ease_factor, interval, repetitions, next_review, last_review)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
               RETURNING *"#,
        )
        .bind(item.id)
        .bind(user.id)
        .bind(&req.item_type)
        .bind(req.item_id)
        .bind(&algorithm)
        .bind(item.ease_factor)
        .bind(item.interval)
        .bind(item.repetitions)
        .bind(item.next_review)
        .bind(item.last_review)
        .fetch_one(&state.db.pool)
        .await?;

        Ok(HttpResponse::Created().json(row))
    }

    pub async fn delete_item(
        item_id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let result = sqlx::query("DELETE FROM srs_items WHERE id = $1 AND user_id = $2")
            .bind(*item_id)
            .bind(user.id)
            .execute(&state.db.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("SRS item {}", item_id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }

    pub async fn get_statistics(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        let row = sqlx::query_as::<_, (i64, i64, i64, f64)>(
            r#"SELECT COUNT(*) AS total,
                      COUNT(*) FILTER (WHERE next_review <= CURRENT_TIMESTAMP) AS due,
                      COUNT(*) FILTER (WHERE repetitions > 0) AS learned,
                      COALESCE(AVG(ease_factor), 2.5) AS avg_ease
               FROM srs_items WHERE user_id = $1"#,
        )
        .bind(user.id)
        .fetch_one(&state.db.pool)
        .await?;

        let next = sqlx::query_scalar::<_, chrono::DateTime<Utc>>(
            "SELECT MIN(next_review) FROM srs_items WHERE user_id = $1 AND next_review > CURRENT_TIMESTAMP",
        )
        .bind(user.id)
        .fetch_one(&state.db.pool)
        .await
        .ok();

        Ok(HttpResponse::Ok().json(serde_json::json!({
            "total_items": row.0,
            "due_items": row.1,
            "learned_items": row.2,
            "average_ease_factor": row.3,
            "retention_rate": if row.0 > 0 { row.2 as f64 / row.0 as f64 * 100.0 } else { 0.0 },
            "next_review_date": next,
        })))
    }
}

// =====================================================================
// EXERCISES
// =====================================================================
pub mod exercises {
    use super::*;

    /// Réponse de liste : énoncé tronqué (aperçu), l'énoncé complet est servi par GET /exercises/{id}
    fn preview(e: Exercise) -> ExerciseResponse {
        let mut r = ExerciseResponse::from(e);
        if r.content.chars().count() > 400 {
            r.content = r.content.chars().take(400).collect::<String>() + "…";
        }
        r
    }

    pub async fn list_exercises(state: web::Data<AppState>) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, Exercise>(
            "SELECT * FROM exercises ORDER BY created_at DESC",
        )
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows.into_iter().map(preview).collect::<Vec<_>>()))
    }

    pub async fn create_exercise(
        req: web::Json<CreateExerciseRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, Exercise>(
            r#"INSERT INTO exercises (module_id, exercise_code, title, description,
                   exercise_type, difficulty_level, content, solution, hint, metadata)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
               RETURNING *"#,
        )
        .bind(req.module_id)
        .bind(&req.exercise_code)
        .bind(&req.title)
        .bind(&req.description)
        .bind(&req.exercise_type)
        .bind(req.difficulty_level)
        .bind(&req.content)
        .bind(&req.solution)
        .bind(&req.hint)
        .bind(&req.metadata)
        .fetch_one(&state.db.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db_err) if db_err.is_foreign_key_violation() => {
                AppError::Validation("Module not found".to_string())
            }
            other => AppError::Database(other),
        })?;

        Ok(HttpResponse::Created().json(ExerciseResponse::from(row)))
    }

    pub async fn get_exercise(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let row = sqlx::query_as::<_, Exercise>("SELECT * FROM exercises WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exercise {}", id)))?;

        // La shape de réponse est TOUJOURS la même (enveloppe), que l'utilisateur
        // soit authentifié ou non : le frontend s'y attend et toute variation
        // casse l'affichage (« Exercice introuvable » pour les anonymes).
        // Seule la solution reste réservée aux utilisateurs authentifiés.
        let interactive = row
            .metadata
            .as_ref()
            .and_then(|m| m.get("interactive"))
            .cloned();
        let authenticated = current_user(&http_req, &state).await.is_ok();
        let solution = if authenticated { row.solution.clone() } else { None };
        Ok(HttpResponse::Ok().json(serde_json::json!({
            "exercise": ExerciseResponse::from(row.clone()),
            "solution": solution,
            "interactive": interactive,
        })))
    }

    pub async fn update_exercise(
        id: web::Path<Uuid>,
        req: web::Json<UpdateExerciseRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, Exercise>(
            r#"UPDATE exercises SET
                   title = COALESCE($2, title),
                   description = COALESCE($3, description),
                   exercise_type = COALESCE($4, exercise_type),
                   difficulty_level = COALESCE($5, difficulty_level),
                   content = COALESCE($6, content),
                   solution = COALESCE($7, solution),
                   hint = COALESCE($8, hint),
                   metadata = COALESCE($9, metadata),
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(*id)
        .bind(&req.title)
        .bind(&req.description)
        .bind(&req.exercise_type)
        .bind(req.difficulty_level)
        .bind(&req.content)
        .bind(&req.solution)
        .bind(&req.hint)
        .bind(&req.metadata)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("Exercise {}", id)))?;
        Ok(HttpResponse::Ok().json(ExerciseResponse::from(row)))
    }

    pub async fn delete_exercise(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let result = sqlx::query("DELETE FROM exercises WHERE id = $1")
            .bind(*id)
            .execute(&state.db.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("Exercise {}", id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }

    pub async fn get_exercises_by_module(
        module_id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, Exercise>(
            "SELECT * FROM exercises WHERE module_id = $1 ORDER BY difficulty_level, exercise_code",
        )
        .bind(*module_id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows.into_iter().map(preview).collect::<Vec<_>>()))
    }

    pub async fn submit_attempt(
        id: web::Path<Uuid>,
        req: web::Json<SubmitAttemptRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        // Verify the exercise exists
        sqlx::query("SELECT id FROM exercises WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exercise {}", id)))?;

        // Le serveur borne le score et DÉRIVE is_correct : le flag envoyé par le
        // client ne fait pas foi (« réussi » ⇔ score = 100 %).
        let score = req
            .score
            .map(|s| if s.is_finite() { s.clamp(0.0, 100.0) } else { 0.0 });
        let is_correct = score.map(|s| s >= 100.0);
        let time_spent = req.time_spent_seconds.map(|t| t.max(0));

        let row = sqlx::query_as::<_, ExerciseAttempt>(
            r#"INSERT INTO exercise_attempts (user_id, exercise_id, attempt_content,
                   score, feedback, is_correct, time_spent_seconds)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               RETURNING *"#,
        )
        .bind(user.id)
        .bind(*id)
        .bind(&req.attempt_content)
        .bind(score)
        .bind(&req.feedback)
        .bind(is_correct)
        .bind(time_spent)
        .fetch_one(&state.db.pool)
        .await?;

        // Recalcule la progression du module : moyenne du meilleur score
        // obtenu par exercice (les non tentés comptent 0).
        let prog = sqlx::query_as::<_, (Uuid, Uuid, String, f64)>(
            r#"SELECT m.id, m.subject_id, m.track,
                      COALESCE(AVG(COALESCE(b.best, 0))::float8, 0) AS completion
               FROM learning_modules m
               JOIN exercises e ON e.module_id = m.id AND e.id = $2
               LEFT JOIN exercises e2 ON e2.module_id = m.id
               LEFT JOIN (
                   SELECT exercise_id, LEAST(GREATEST(MAX(score), 0), 100) AS best
                   FROM exercise_attempts WHERE user_id = $1
                   GROUP BY exercise_id
               ) b ON b.exercise_id = e2.id
               GROUP BY m.id, m.subject_id, m.track"#,
        )
        .bind(user.id)
        .bind(*id)
        .fetch_optional(&state.db.pool)
        .await;

        if let Ok(Some((module_id, subject_id, track, completion))) = prog {
            // Les deux colonnes sont NOT NULL : 0 côté non concerné.
            let (official, eliterama): (f64, f64) = if track == "official" {
                (completion, 0.0)
            } else {
                (0.0, completion)
            };
            let mastery = if completion >= 90.0 {
                "expert"
            } else if completion >= 70.0 {
                "advanced"
            } else if completion >= 40.0 {
                "intermediate"
            } else {
                "beginner"
            };
            let _ = sqlx::query(
                r#"INSERT INTO user_progress (user_id, subject_id, module_id,
                       completion_percentage, official_completion, eliterama_completion,
                       mastery_level)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)
                   ON CONFLICT (user_id, subject_id, module_id) DO UPDATE SET
                       completion_percentage = EXCLUDED.completion_percentage,
                       official_completion = GREATEST(EXCLUDED.official_completion,
                                                      user_progress.official_completion),
                       eliterama_completion = GREATEST(EXCLUDED.eliterama_completion,
                                                       user_progress.eliterama_completion),
                       mastery_level = EXCLUDED.mastery_level,
                       last_accessed = CURRENT_TIMESTAMP,
                       updated_at = CURRENT_TIMESTAMP"#,
            )
            .bind(user.id)
            .bind(subject_id)
            .bind(module_id)
            .bind(completion)
            .bind(official)
            .bind(eliterama)
            .bind(mastery)
            .execute(&state.db.pool)
            .await;
        }

        Ok(HttpResponse::Created().json(row))
    }

    pub async fn get_user_attempts(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, AttemptListItem>(
            r#"SELECT a.exercise_id, a.is_correct, a.score, a.time_spent_seconds, a.created_at,
                      e.title AS exercise_title, s.name AS subject_name
               FROM exercise_attempts a
               JOIN exercises e ON e.id = a.exercise_id
               JOIN learning_modules m ON m.id = e.module_id
               JOIN subjects s ON s.id = m.subject_id
               WHERE a.user_id = $1
               ORDER BY a.created_at DESC LIMIT 50"#,
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }
}

// =====================================================================
// EXAMS (epreuves chronometrees : brevet, bac, elite)
// =====================================================================
pub mod exams {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub struct ExamListQuery {
        pub exam_type: Option<String>,
        pub subject_id: Option<Uuid>,
        pub grade_level: Option<String>,
    }

    /// List exams, optionally filtered by type / subject / grade.
    pub async fn list_exams(
        query: web::Query<ExamListQuery>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let rows = sqlx::query_as::<_, ExamListItem>(
            r#"SELECT e.id, e.exam_code, e.title, e.exam_type, e.subject_id,
                      s.name AS subject_name, e.grade_level, e.year, e.session,
                      e.duration_minutes, e.total_points, e.track, e.source_label,
                      (SELECT COUNT(*) FROM exam_questions q WHERE q.exam_id = e.id) AS question_count,
                      FALSE AS has_elite_variant
               FROM exams e
               LEFT JOIN subjects s ON s.id = e.subject_id
               WHERE ($1::varchar IS NULL OR e.exam_type = $1)
                 AND ($2::uuid IS NULL OR e.subject_id = $2)
                 AND ($3::varchar IS NULL OR e.grade_level = $3)
               ORDER BY e.exam_type, e.year DESC NULLS LAST, e.title"#,
        )
        .bind(&query.exam_type)
        .bind(query.subject_id)
        .bind(&query.grade_level)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    /// Exam detail for the timed player — questions without solutions.
    pub async fn get_exam(
        id: web::Path<Uuid>,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let exam = sqlx::query_as::<_, Exam>("SELECT * FROM exams WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exam {}", id)))?;

        let subject_name = sqlx::query_scalar::<_, String>(
            "SELECT name FROM subjects WHERE id = $1",
        )
        .bind(exam.subject_id)
        .fetch_optional(&state.db.pool)
        .await?;

        let questions = sqlx::query_as::<_, ExamQuestion>(
            "SELECT * FROM exam_questions WHERE exam_id = $1 ORDER BY position",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        Ok(HttpResponse::Ok().json(ExamDetail {
            exam,
            subject_name,
            questions: questions.into_iter().map(ExamQuestionPublic::from).collect(),
        }))
    }

    /// Start (or resume) an attempt for this exam.
    pub async fn start_attempt(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        sqlx::query("SELECT id FROM exams WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exam {}", id)))?;

        if let Some(existing) = sqlx::query_as::<_, ExamAttempt>(
            r#"SELECT * FROM exam_attempts
               WHERE user_id = $1 AND exam_id = $2 AND status = 'in_progress'
               ORDER BY started_at DESC LIMIT 1"#,
        )
        .bind(user.id)
        .bind(*id)
        .fetch_optional(&state.db.pool)
        .await?
        {
            return Ok(HttpResponse::Ok().json(existing));
        }

        let row = sqlx::query_as::<_, ExamAttempt>(
            r#"INSERT INTO exam_attempts (user_id, exam_id, status, total_points)
               VALUES ($1, $2, 'in_progress',
                       (SELECT total_points FROM exams WHERE id = $2))
               RETURNING *"#,
        )
        .bind(user.id)
        .bind(*id)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Created().json(row))
    }

    /// Submit answers + scores; returns the full correction.
    pub async fn submit_attempt(
        id: web::Path<Uuid>,
        req: web::Json<SubmitExamAttemptRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        let exam = sqlx::query_as::<_, Exam>("SELECT * FROM exams WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exam {}", id)))?;

        // Une copie sans réponses ne débloque pas le corrigé.
        let answers_empty = match &req.answers {
            None => true,
            Some(serde_json::Value::Array(a)) => a.is_empty(),
            Some(serde_json::Value::Object(o)) => o.is_empty(),
            Some(serde_json::Value::Null) => true,
            _ => false,
        };
        if answers_empty {
            return Err(AppError::Validation(
                "Réponses manquantes — la copie n'a pas été envoyée.".to_string(),
            ));
        }
        let auto_score = req
            .auto_score
            .map(|s| if s.is_finite() { s.clamp(0.0, exam.total_points) } else { 0.0 });
        let self_score = req
            .self_score
            .map(|s| if s.is_finite() { s.clamp(0.0, exam.total_points) } else { 0.0 });
        let duration = req.duration_seconds.map(|d| d.max(0));

        // Une composition = une seule tentative : si une tentative `in_progress` existe
        // (créée par /start), on la complète au lieu d'en créer une deuxième, vide.
        let in_progress = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM exam_attempts \
             WHERE user_id = $1 AND exam_id = $2 AND status = 'in_progress' \
             ORDER BY started_at DESC LIMIT 1",
        )
        .bind(user.id)
        .bind(*id)
        .fetch_optional(&state.db.pool)
        .await?;

        let attempt = if let Some(attempt_id) = in_progress {
            sqlx::query_as::<_, ExamAttempt>(
                r#"UPDATE exam_attempts SET status = 'submitted', finished_at = NOW(),
                           duration_seconds = $2, answers = $3, auto_score = $4,
                           self_score = $5, total_points = $6
                   WHERE id = $1
                   RETURNING *"#,
            )
            .bind(attempt_id)
            .bind(duration)
            .bind(&req.answers)
            .bind(auto_score)
            .bind(self_score)
            .bind(exam.total_points)
            .fetch_one(&state.db.pool)
            .await?
        } else {
            sqlx::query_as::<_, ExamAttempt>(
                r#"INSERT INTO exam_attempts (user_id, exam_id, status, finished_at,
                           duration_seconds, answers, auto_score, self_score, total_points)
                   VALUES ($1, $2, 'submitted', NOW(), $3, $4, $5, $6, $7)
                   RETURNING *"#,
            )
            .bind(user.id)
            .bind(*id)
            .bind(duration)
            .bind(&req.answers)
            .bind(auto_score)
            .bind(self_score)
            .bind(exam.total_points)
            .fetch_one(&state.db.pool)
            .await?
        };

        Ok(HttpResponse::Created().json(serde_json::json!({ "attempt": attempt })))
    }

    /// Full correction (solutions) — only after a submitted attempt.
    pub async fn get_correction(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        let attempt = sqlx::query_as::<_, ExamAttempt>(
            r#"SELECT * FROM exam_attempts
               WHERE user_id = $1 AND exam_id = $2 AND status <> 'in_progress'
               ORDER BY finished_at DESC NULLS LAST LIMIT 1"#,
        )
        .bind(user.id)
        .bind(*id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::Authorization(
            "Submit the exam before viewing the correction".to_string(),
        ))?;

        let exam = sqlx::query_as::<_, Exam>("SELECT * FROM exams WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("Exam {}", id)))?;

        let subject_name = sqlx::query_scalar::<_, String>(
            "SELECT name FROM subjects WHERE id = $1",
        )
        .bind(exam.subject_id)
        .fetch_optional(&state.db.pool)
        .await?;

        let questions = sqlx::query_as::<_, ExamQuestion>(
            "SELECT * FROM exam_questions WHERE exam_id = $1 ORDER BY position",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        Ok(HttpResponse::Ok().json(ExamCorrection {
            exam,
            subject_name,
            questions,
            attempt_id: attempt.id,
            auto_score: attempt.auto_score,
            self_score: attempt.self_score,
            answers: attempt.answers,
        }))
    }

    /// Update the self-graded score after reading the correction.
    pub async fn grade_attempt(
        attempt_id: web::Path<Uuid>,
        req: web::Json<GradeExamAttemptRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;

        let self_score = if req.self_score.is_finite() {
            req.self_score.max(0.0)
        } else {
            0.0
        };
        let row = sqlx::query_as::<_, ExamAttempt>(
            r#"UPDATE exam_attempts SET self_score = LEAST($3, COALESCE(total_points, $3)),
                   status = 'graded', updated_at = NOW()
               WHERE id = $1 AND user_id = $2 AND status <> 'in_progress'
               RETURNING *"#,
        )
        .bind(*attempt_id)
        .bind(user.id)
        .bind(self_score)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound("Submitted attempt".to_string()))?;

        Ok(HttpResponse::Ok().json(row))
    }

    /// Current user's exam attempt history.
    pub async fn get_attempts(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, ExamAttemptHistoryItem>(
            r#"SELECT a.id, a.exam_id, e.exam_code, e.title, e.exam_type, a.status,
                      a.auto_score, a.self_score, a.total_points,
                      e.total_points AS exam_total_points,
                      a.duration_seconds, a.finished_at
               FROM exam_attempts a
               JOIN exams e ON e.id = a.exam_id
               WHERE a.user_id = $1
               ORDER BY a.finished_at DESC NULLS LAST, a.started_at DESC
               LIMIT 100"#,
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }
}

// =====================================================================
// ACTIVITY (usage tracking heartbeat)
// =====================================================================
pub mod activity {
    use super::*;
    use serde::Deserialize;

    /// A session is closed after this much inactivity (minutes).
    const SESSION_GAP_MINUTES: i32 = 15;

    #[derive(Debug, Deserialize)]
    pub struct HeartbeatRequest {
        /// Current frontend route, e.g. "/exercises".
        pub path: Option<String>,
        /// True when this ping corresponds to a page navigation.
        pub page_view: Option<bool>,
        /// Identifiant navigateur : retire la présence anonyme du même
        /// navigateur quand il est connecté (pas de double comptage live).
        pub visitor_id: Option<String>,
        /// Onglet visible ? Un onglet en arrière-plan ne compte pas « en direct ».
        pub visible: Option<bool>,
    }

    /// Fenêtre « en direct » : vu dans les 2 dernières minutes (ping 60 s).
    pub const LIVE_WINDOW_SECONDS: i32 = 120;

    fn valid_visitor_id(v: Option<&str>) -> Option<&str> {
        v.map(|s| s.trim()).filter(|s| !s.is_empty() && s.len() <= 64)
    }

    fn device_of(http_req: &HttpRequest) -> String {
        let ua = http_req
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        parse_user_agent(ua).0
    }

    /// Rafraîchit la présence live d'une personne : compte connecté
    /// (clé `u:`) sinon visiteur anonyme (clé `v:`). Best effort — une
    /// erreur n'interrompt jamais la requête de tracking.
    async fn touch_presence(
        pool: &sqlx::PgPool,
        user_id: Option<Uuid>,
        visitor_id: Option<&str>,
        ip_hash: Option<&str>,
        path: Option<&str>,
        device: &str,
    ) {
        let key = match (user_id, visitor_id) {
            (Some(u), _) => format!("u:{u}"),
            (None, Some(v)) => format!("v:{v}"),
            (None, None) => return,
        };
        let res = sqlx::query(
            r#"INSERT INTO live_presence
                 (presence_key, user_id, visitor_id, ip_hash, path, device_type, last_seen_at)
               VALUES ($1, $2, $3, $4, $5, $6, CURRENT_TIMESTAMP)
               ON CONFLICT (presence_key) DO UPDATE SET
                 visitor_id = COALESCE(EXCLUDED.visitor_id, live_presence.visitor_id),
                 ip_hash = COALESCE(EXCLUDED.ip_hash, live_presence.ip_hash),
                 path = COALESCE(EXCLUDED.path, live_presence.path),
                 device_type = EXCLUDED.device_type,
                 last_seen_at = CURRENT_TIMESTAMP"#,
        )
        .bind(&key)
        .bind(user_id)
        .bind(visitor_id)
        .bind(ip_hash)
        .bind(path)
        .bind(device)
        .execute(pool)
        .await;
        if let Err(e) = res {
            log::warn!("presence upsert failed: {}", e);
            return;
        }
        // Le navigateur vient de se connecter : sa présence anonyme disparaît.
        if let (Some(_), Some(v)) = (user_id, visitor_id) {
            let _ = sqlx::query("DELETE FROM live_presence WHERE presence_key = $1")
                .bind(format!("v:{v}"))
                .execute(pool)
                .await;
        }
    }

    #[derive(Debug, Deserialize)]
    pub struct PingRequest {
        pub visitor_id: String,
        pub path: Option<String>,
    }

    /// POST /api/v1/activity/ping — signal de présence (toutes les 60 s,
    /// onglet visible) pour les visiteurs non connectés. Auth optionnelle.
    pub async fn ping(
        req: web::Json<PingRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        rate_limit(
            &format!("ping:{}", client_ip(&http_req, &state)),
            120,
            std::time::Duration::from_secs(60),
        )?;
        let Some(vid) = valid_visitor_id(Some(&req.visitor_id)) else {
            return Err(AppError::Validation("Ping invalide".to_string()));
        };
        let path = req
            .path
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 255);
        let user_id = current_user(&http_req, &state).await.ok().map(|u| u.id);
        let ip_hash = track_geo(&http_req, &state);
        touch_presence(
            &state.db.pool,
            user_id,
            Some(vid),
            ip_hash.as_deref(),
            path,
            &device_of(&http_req),
        )
        .await;
        Ok(HttpResponse::Ok().json(serde_json::json!({ "ok": true })))
    }

    #[derive(Debug, Deserialize)]
    pub struct LocationRequest {
        pub latitude: f64,
        pub longitude: f64,
    }

    /// POST /api/v1/activity/location — position navigateur partagée par
    /// un compte connecté (opt-in). Reverse-géocodée puis attachée au
    /// hash de l'IP courante (source 'gps') : corrige la ville que la
    /// géoloc IP donne parfois de travers, pour toutes les stats de ce
    /// navigateur. Auth requise — les visiteurs anonymes restent en
    /// géoloc IP approximative.
    pub async fn share_location(
        req: web::Json<LocationRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let (lat, lon) = (req.latitude, req.longitude);
        if !lat.is_finite()
            || !lon.is_finite()
            || !(-90.0..=90.0).contains(&lat)
            || !(-180.0..=180.0).contains(&lon)
        {
            return Err(AppError::Validation("Coordonnées invalides".to_string()));
        }
        rate_limit(
            &format!("location:{}", user.id),
            10,
            std::time::Duration::from_secs(3600),
        )?;
        // IP privée (accès local) : rien à corriger, pas une erreur.
        let Some(ip_hash) = track_geo(&http_req, &state) else {
            return Ok(HttpResponse::Ok().json(serde_json::json!({ "ok": false })));
        };
        let place = geo::set_precise(&state.db.pool, &ip_hash, lat, lon)
            .await
            .map_err(|e| AppError::Internal(format!("geo precise failed: {}", e)))?;
        Ok(HttpResponse::Ok().json(place))
    }

    /// POST /api/v1/activity/heartbeat — called periodically by the frontend
    /// while a user is logged in. Reuses the open session (< 15 min idle)
    /// or opens a new one.
    pub async fn heartbeat(
        req: web::Json<HeartbeatRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let page_view = req.page_view.unwrap_or(false);
        // last_path is VARCHAR(255): drop oversized values instead of
        // failing the whole heartbeat with a length error.
        let last_path = req
            .path
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && s.len() <= 255);
        // Localisation : le heartbeat alimente la géoloc des comptes
        // existants sans attendre une navigation (voir ip_geo_cache).
        let ip_hash = track_geo(&http_req, &state);

        let updated = sqlx::query(
            r#"UPDATE user_sessions SET
                   last_seen_at = CURRENT_TIMESTAMP,
                   page_views = page_views + CASE WHEN $2 THEN 1 ELSE 0 END,
                   last_path = COALESCE($3, last_path),
                   ip_hash = COALESCE($5, ip_hash)
               WHERE id = (
                   SELECT id FROM user_sessions
                   WHERE user_id = $1
                     AND last_seen_at > CURRENT_TIMESTAMP - make_interval(mins => $4)
                   ORDER BY last_seen_at DESC
                   LIMIT 1
               )"#,
        )
        .bind(user.id)
        .bind(page_view)
        .bind(last_path)
        .bind(SESSION_GAP_MINUTES)
        .bind(&ip_hash)
        .execute(&state.db.pool)
        .await?;

        if updated.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO user_sessions (user_id, page_views, last_path, ip_hash) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(user.id)
            .bind(if page_view { 1 } else { 0 })
            .bind(last_path)
            .bind(&ip_hash)
            .execute(&state.db.pool)
            .await?;
        }

        if req.visible != Some(false) {
            touch_presence(
                &state.db.pool,
                Some(user.id),
                valid_visitor_id(req.visitor_id.as_deref()),
                ip_hash.as_deref(),
                last_path,
                &device_of(&http_req),
            )
            .await;
        }

        Ok(HttpResponse::Ok().json(serde_json::json!({ "ok": true })))
    }

    #[derive(Debug, Deserialize)]
    pub struct PageViewRequest {
        /// Anonymous visitor id stored in the browser (localStorage).
        pub visitor_id: String,
        pub path: String,
        /// Sent only on the first hit (landing page) by the frontend.
        pub referrer: Option<String>,
        pub utm_source: Option<String>,
        pub utm_medium: Option<String>,
        pub utm_campaign: Option<String>,
    }

    /// POST /api/v1/activity/pageview — public beacon fired on every route
    /// change, for anonymous visitors AND logged-in users (optional auth).
    pub async fn pageview(
        req: web::Json<PageViewRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        rate_limit(
            &format!("pv:{}", client_ip(&http_req, &state)),
            300,
            std::time::Duration::from_secs(60),
        )?;
        if req.visitor_id.is_empty()
            || req.visitor_id.len() > 64
            || req.path.is_empty()
            || req.path.len() > 255
        {
            return Err(AppError::Validation("Pageview invalide".to_string()));
        }

        // Optional auth: a bearer token links the view to the account.
        let user_id = match current_user(&http_req, &state).await {
            Ok(u) => Some(u.id),
            Err(_) => None,
        };

        // Only the landing hit carries attribution data; other views keep
        // referrer/UTM NULL so first-touch attribution stays meaningful.
        let ref_domain = req.referrer.as_deref().and_then(referrer_domain);
        // Truncate to the target column size rather than failing the insert.
        fn keep<'a>(v: &'a Option<String>, max: usize) -> Option<&'a str> {
            v.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| {
                let mut end = s.len().min(max);
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                &s[..end]
            })
        }

        let ua = http_req
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (device, browser, os) = parse_user_agent(ua);

        let ip_hash = track_geo(&http_req, &state);

        sqlx::query(
            r#"INSERT INTO page_views
               (visitor_id, user_id, path, referrer, referrer_domain,
                utm_source, utm_medium, utm_campaign, device_type, browser, os, ip_hash)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)"#,
        )
        .bind(&req.visitor_id)
        .bind(user_id)
        .bind(&req.path)
        .bind(keep(&req.referrer, 255))
        .bind(&ref_domain)
        .bind(keep(&req.utm_source, 100))
        .bind(keep(&req.utm_medium, 100))
        .bind(keep(&req.utm_campaign, 150))
        .bind(&device)
        .bind(&browser)
        .bind(&os)
        .bind(&ip_hash)
        .execute(&state.db.pool)
        .await?;

        // A logged-in visitor id is stable across sessions: make sure
        // earlier anonymous views from this browser get linked too.
        if let Some(uid) = user_id {
            let _ = sqlx::query(
                "UPDATE page_views SET user_id = $1 WHERE visitor_id = $2 AND user_id IS NULL",
            )
            .bind(uid)
            .bind(&req.visitor_id)
            .execute(&state.db.pool)
            .await;
        }

        touch_presence(
            &state.db.pool,
            user_id,
            Some(&req.visitor_id),
            ip_hash.as_deref(),
            Some(&req.path),
            &device,
        )
        .await;

        Ok(HttpResponse::Ok().json(serde_json::json!({ "ok": true })))
    }
}

// =====================================================================
// MESSAGES (student side — recommendations & notes sent by admins)
// =====================================================================
pub mod messages {
    use super::*;

    pub async fn list_my_messages(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, UserMessage>(
            "SELECT * FROM user_messages WHERE user_id = $1 \
             ORDER BY read_at IS NULL DESC, created_at DESC LIMIT 100",
        )
        .bind(user.id)
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn unread_count(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        let n = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM user_messages WHERE user_id = $1 AND read_at IS NULL",
        )
        .bind(user.id)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({ "unread": n })))
    }

    pub async fn mark_read(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        sqlx::query(
            "UPDATE user_messages SET read_at = CURRENT_TIMESTAMP \
             WHERE id = $1 AND user_id = $2 AND read_at IS NULL",
        )
        .bind(*id)
        .bind(user.id)
        .execute(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({ "read": true })))
    }

    pub async fn mark_all_read(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let user = current_user(&http_req, &state).await?;
        sqlx::query(
            "UPDATE user_messages SET read_at = CURRENT_TIMESTAMP \
             WHERE user_id = $1 AND read_at IS NULL",
        )
        .bind(user.id)
        .execute(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(serde_json::json!({ "read": true })))
    }
}

// =====================================================================
// ADMIN
// =====================================================================
pub mod admin {
    use super::*;

    /// Shared SELECT for the enriched admin user list.
    const ADMIN_USER_SELECT: &str = r#"
        SELECT u.id, u.email, u.username, u.first_name, u.last_name, u.grade_level,
               u.role, u.email_verified, u.is_active, u.plan, u.plan_expires_at,
               u.created_at, u.last_login_at,
               sess.last_seen_at,
               COALESCE(auth.cnt, 0) AS login_count,
               COALESCE(sess.seconds, 0) AS session_seconds,
               COALESCE(ex.seconds, 0) AS exercise_seconds,
               COALESCE(ex.cnt, 0) AS exercise_attempts,
               COALESCE(xm.cnt, 0) AS exam_attempts,
               COALESCE(ex.avg_score, 0)::float8 AS average_score,
               geo.city AS last_city,
               geo.country_name AS last_country,
               u.avatar_url
        FROM users u
        LEFT JOIN (
            SELECT user_id, MAX(last_seen_at) AS last_seen_at,
                   SUM(GREATEST(EXTRACT(EPOCH FROM (last_seen_at - started_at))::bigint, 0))::bigint AS seconds
            FROM user_sessions GROUP BY user_id
        ) sess ON sess.user_id = u.id
        LEFT JOIN (
            SELECT user_id, COUNT(*) AS cnt FROM auth_events
            WHERE kind IN ('register', 'login') GROUP BY user_id
        ) auth ON auth.user_id = u.id
        LEFT JOIN (
            SELECT user_id, COUNT(*) AS cnt,
                   COALESCE(SUM(time_spent_seconds), 0) AS seconds,
                   COALESCE(AVG(score), 0) AS avg_score
            FROM exercise_attempts GROUP BY user_id
        ) ex ON ex.user_id = u.id
        LEFT JOIN (
            SELECT user_id, COUNT(*) AS cnt FROM exam_attempts
            WHERE status <> 'in_progress' GROUP BY user_id
        ) xm ON xm.user_id = u.id
        LEFT JOIN (
            SELECT DISTINCT ON (ev.user_id) ev.user_id, g.city, g.country_name
            FROM (
                SELECT user_id, ip_hash, created_at FROM auth_events
                WHERE ip_hash IS NOT NULL AND user_id IS NOT NULL
                UNION ALL
                SELECT user_id, ip_hash, created_at FROM page_views
                WHERE ip_hash IS NOT NULL AND user_id IS NOT NULL
                UNION ALL
                SELECT user_id, ip_hash, last_seen_at AS created_at FROM user_sessions
                WHERE ip_hash IS NOT NULL
            ) ev
            JOIN ip_geo_cache g ON g.ip_hash = ev.ip_hash
                AND g.country_code IS NOT NULL
            ORDER BY ev.user_id, ev.created_at DESC
        ) geo ON geo.user_id = u.id
    "#;

    pub async fn list_users(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, AdminUserListItem>(
            &format!("{} ORDER BY u.created_at DESC", ADMIN_USER_SELECT),
        )
        .fetch_all(&state.db.pool)
        .await?;
        Ok(HttpResponse::Ok().json(rows))
    }

    pub async fn get_user(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(*id)
            .fetch_optional(&state.db.pool)
            .await?
            .ok_or_else(|| AppError::NotFound(format!("User {}", id)))?;
        Ok(HttpResponse::Ok().json(UserResponse::from(row)))
    }

    /// Full 360° view of one user: profile + usage + learning activity.
    pub async fn get_user_detail(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;

        let user = sqlx::query_as::<_, AdminUserListItem>(
            &format!("{} WHERE u.id = $1", ADMIN_USER_SELECT),
        )
        .bind(*id)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("User {}", id)))?;

        let sessions = sqlx::query_as::<_, UserSession>(
            "SELECT * FROM user_sessions WHERE user_id = $1 \
             ORDER BY last_seen_at DESC LIMIT 30",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let events = sqlx::query_as::<_, AuthEvent>(
            "SELECT * FROM auth_events WHERE user_id = $1 \
             ORDER BY created_at DESC LIMIT 50",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let attempts = sqlx::query_as::<_, AdminAttemptItem>(
            r#"SELECT e.title AS exercise_title, s.name AS subject_name,
                      a.score, a.is_correct, a.time_spent_seconds, a.created_at
               FROM exercise_attempts a
               JOIN exercises e ON e.id = a.exercise_id
               JOIN learning_modules m ON m.id = e.module_id
               JOIN subjects s ON s.id = m.subject_id
               WHERE a.user_id = $1
               ORDER BY a.created_at DESC LIMIT 30"#,
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let exam_attempts = sqlx::query_as::<_, ExamAttemptHistoryItem>(
            r#"SELECT a.id, a.exam_id, e.exam_code, e.title, e.exam_type, a.status,
                      a.auto_score, a.self_score, a.total_points,
                      e.total_points AS exam_total_points,
                      a.duration_seconds, a.finished_at
               FROM exam_attempts a
               JOIN exams e ON e.id = a.exam_id
               WHERE a.user_id = $1
               ORDER BY a.finished_at DESC NULLS LAST, a.started_at DESC
               LIMIT 30"#,
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let subject_progress = sqlx::query_as::<_, AdminSubjectProgress>(
            r#"SELECT s.name AS subject_name, up.completion_percentage,
                      up.mastery_level, up.last_accessed
               FROM user_progress up
               JOIN subjects s ON s.id = up.subject_id
               WHERE up.user_id = $1
               ORDER BY up.last_accessed DESC"#,
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let messages = sqlx::query_as::<_, UserMessage>(
            "SELECT * FROM user_messages WHERE user_id = $1 \
             ORDER BY created_at DESC LIMIT 50",
        )
        .bind(*id)
        .fetch_all(&state.db.pool)
        .await?;

        let srs_due = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM srs_items \
             WHERE user_id = $1 AND next_review <= CURRENT_TIMESTAMP",
        )
        .bind(*id)
        .fetch_one(&state.db.pool)
        .await
        .unwrap_or(0);

        Ok(HttpResponse::Ok().json(serde_json::json!({
            "user": user,
            "sessions": sessions,
            "auth_events": events,
            "exercise_attempts": attempts,
            "exam_attempts": exam_attempts,
            "subject_progress": subject_progress,
            "messages": messages,
            "srs_due": srs_due,
        })))
    }

    pub async fn update_user(
        id: web::Path<Uuid>,
        req: web::Json<crate::models::user::UpdateUserRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let row = sqlx::query_as::<_, User>(
            r#"UPDATE users SET
                   email = COALESCE($2, email),
                   username = COALESCE($3, username),
                   first_name = COALESCE($4, first_name),
                   last_name = COALESCE($5, last_name),
                   grade_level = COALESCE($6, grade_level),
                   is_active = COALESCE($7, is_active),
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = $1
               RETURNING *"#,
        )
        .bind(*id)
        .bind(req.email.as_deref().map(norm_email))
        .bind(&req.username)
        .bind(&req.first_name)
        .bind(&req.last_name)
        .bind(&req.grade_level)
        .bind(req.is_active)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("User {}", id)))?;
        Ok(HttpResponse::Ok().json(UserResponse::from(row)))
    }

    pub async fn delete_user(
        id: web::Path<Uuid>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let admin = require_admin(&http_req, &state).await?;
        if admin.id == *id {
            return Err(AppError::Validation(
                "Impossible de supprimer votre propre compte".to_string(),
            ));
        }
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(*id)
            .execute(&state.db.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(format!("User {}", id)));
        }
        Ok(HttpResponse::NoContent().finish())
    }

    /// Platform KPIs for the admin dashboard header.
    pub async fn get_overview(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;

        let (total, verified, s7, s30) = sqlx::query_as::<_, (i64, i64, i64, i64)>(
            r#"SELECT COUNT(*),
                      COUNT(*) FILTER (WHERE email_verified),
                      COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days'),
                      COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '30 days')
               FROM users"#,
        )
        .fetch_one(&state.db.pool)
        .await?;

        let logins_30d = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM auth_events \
             WHERE kind = 'login' AND created_at > NOW() - INTERVAL '30 days'",
        )
        .fetch_one(&state.db.pool)
        .await?;

        // "Active" = heartbeat session OR exercise attempt OR exam attempt.
        let (active_today, active_7d, active_30d) = sqlx::query_as::<_, (i64, i64, i64)>(
            r#"SELECT COUNT(DISTINCT user_id) FILTER (WHERE ts > NOW() - INTERVAL '1 day'),
                      COUNT(DISTINCT user_id) FILTER (WHERE ts > NOW() - INTERVAL '7 days'),
                      COUNT(DISTINCT user_id) FILTER (WHERE ts > NOW() - INTERVAL '30 days')
               FROM (
                   SELECT user_id, last_seen_at AS ts FROM user_sessions
                   UNION ALL SELECT user_id, created_at FROM exercise_attempts
                   UNION ALL SELECT user_id, started_at FROM exam_attempts
               ) a"#,
        )
        .fetch_one(&state.db.pool)
        .await?;

        let usage_seconds_30d = sqlx::query_scalar::<_, i64>(
            "SELECT COALESCE(SUM(GREATEST(EXTRACT(EPOCH FROM (last_seen_at - started_at))::bigint, 0))::bigint, 0) \
             FROM user_sessions WHERE last_seen_at > NOW() - INTERVAL '30 days'",
        )
        .fetch_one(&state.db.pool)
        .await?;

        let exercise_attempts_30d = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM exercise_attempts \
             WHERE created_at > NOW() - INTERVAL '30 days'",
        )
        .fetch_one(&state.db.pool)
        .await?;

        let exam_attempts_30d = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM exam_attempts \
             WHERE started_at > NOW() - INTERVAL '30 days'",
        )
        .fetch_one(&state.db.pool)
        .await?;

        Ok(HttpResponse::Ok().json(AdminOverview {
            total_users: total,
            verified_users: verified,
            signups_7d: s7,
            signups_30d: s30,
            logins_30d,
            active_today,
            active_7d,
            active_30d,
            usage_seconds_30d,
            exercise_attempts_30d,
            exam_attempts_30d,
        }))
    }

    /// Daily signups / logins / active users / usage time over N days.
    pub async fn get_timeseries(
        query: web::Query<std::collections::HashMap<String, String>>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let days: i32 = query
            .get("days")
            .and_then(|d| d.parse().ok())
            .unwrap_or(30)
            .clamp(1, 365);

        let rows = sqlx::query_as::<_, AdminDayPoint>(
            r#"SELECT d.day::date AS day,
                      COALESCE(s.cnt, 0) AS signups,
                      COALESCE(l.cnt, 0) AS logins,
                      COALESCE(a.cnt, 0) AS active_users,
                      COALESCE(sess.seconds, 0) AS session_seconds
               FROM generate_series(
                        CURRENT_DATE - ($1::int - 1),
                        CURRENT_DATE, INTERVAL '1 day') AS d(day)
               LEFT JOIN (
                   SELECT created_at::date AS d, COUNT(*) AS cnt
                   FROM users GROUP BY 1
               ) s ON s.d = d.day::date
               LEFT JOIN (
                   SELECT created_at::date AS d, COUNT(*) AS cnt
                   FROM auth_events WHERE kind = 'login' GROUP BY 1
               ) l ON l.d = d.day::date
               LEFT JOIN (
                   SELECT day, COUNT(DISTINCT user_id) AS cnt FROM (
                       SELECT user_id, last_seen_at::date AS day FROM user_sessions
                       UNION ALL
                       SELECT user_id, created_at::date FROM exercise_attempts
                       UNION ALL
                       SELECT user_id, started_at::date FROM exam_attempts
                   ) x GROUP BY day
               ) a ON a.day = d.day::date
               LEFT JOIN (
                   SELECT last_seen_at::date AS d,
                          SUM(GREATEST(EXTRACT(EPOCH FROM (last_seen_at - started_at))::bigint, 0))::bigint AS seconds
                   FROM user_sessions GROUP BY 1
               ) sess ON sess.d = d.day::date
               ORDER BY day"#,
        )
        .bind(days)
        .fetch_all(&state.db.pool)
        .await?;

        Ok(HttpResponse::Ok().json(rows))
    }

    /// Subscription funnel: free vs premium, conversion, churn signals.
    pub async fn get_subscription_stats(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;

        let (total, free, premium, premium_active, premium_expired, expiring, unverified) =
            sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64, i64)>(
                r#"SELECT COUNT(*),
                          COUNT(*) FILTER (WHERE COALESCE(plan, 'free') = 'free'),
                          COUNT(*) FILTER (WHERE plan = 'premium'),
                          COUNT(*) FILTER (WHERE plan = 'premium'
                                AND (plan_expires_at IS NULL OR plan_expires_at > NOW())),
                          COUNT(*) FILTER (WHERE plan = 'premium'
                                AND plan_expires_at IS NOT NULL AND plan_expires_at <= NOW()),
                          COUNT(*) FILTER (WHERE plan = 'premium'
                                AND plan_expires_at BETWEEN NOW() AND NOW() + INTERVAL '30 days'),
                          COUNT(*) FILTER (WHERE NOT email_verified)
                   FROM users WHERE role <> 'admin'"#,
            )
            .fetch_one(&state.db.pool)
            .await?;

        // Inactive = no activity signal in the last 30 days.
        let inactive_30d = sqlx::query_scalar::<_, i64>(
            r#"SELECT COUNT(*) FROM users u
               WHERE u.role <> 'admin' AND NOT EXISTS (
                   SELECT 1 FROM (
                       SELECT user_id, last_seen_at AS ts FROM user_sessions
                       UNION ALL SELECT user_id, created_at FROM exercise_attempts
                       UNION ALL SELECT user_id, started_at FROM exam_attempts
                       UNION ALL SELECT user_id, created_at FROM auth_events
                   ) a WHERE a.user_id = u.id AND a.ts > NOW() - INTERVAL '30 days'
               )"#,
        )
        .fetch_one(&state.db.pool)
        .await?;

        let by_grade = sqlx::query_as::<_, GradePlanCount>(
            r#"SELECT grade_level, COUNT(*) AS total,
                      COUNT(*) FILTER (WHERE plan = 'premium') AS premium
               FROM users WHERE role <> 'admin'
               GROUP BY grade_level ORDER BY total DESC"#,
        )
        .fetch_all(&state.db.pool)
        .await?;

        let conversion_rate = if total > 0 {
            premium as f64 * 100.0 / total as f64
        } else {
            0.0
        };

        Ok(HttpResponse::Ok().json(SubscriptionStats {
            total_users: total,
            free_users: free,
            premium_users: premium,
            premium_active,
            premium_expired,
            premium_expiring_30d: expiring,
            conversion_rate,
            unverified_users: unverified,
            inactive_30d,
            by_grade,
        }))
    }

    /// Send a follow-up message / personalized recommendation to a user.
    pub async fn send_message(
        id: web::Path<Uuid>,
        req: web::Json<SendMessageRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        let admin = require_admin(&http_req, &state).await?;
        if req.body.trim().is_empty() {
            return Err(AppError::Validation("Le message ne peut pas être vide".to_string()));
        }
        if !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
            .bind(*id)
            .fetch_one(&state.db.pool)
            .await?
        {
            return Err(AppError::NotFound(format!("User {}", id)));
        }
        let row = sqlx::query_as::<_, UserMessage>(
            "INSERT INTO user_messages (user_id, author_id, kind, title, body) \
             VALUES ($1, $2, COALESCE($3, 'recommendation'), $4, $5) RETURNING *",
        )
        .bind(*id)
        .bind(admin.id)
        .bind(&req.kind)
        .bind(&req.title)
        .bind(&req.body)
        .fetch_one(&state.db.pool)
        .await?;
        Ok(HttpResponse::Created().json(row))
    }

    /// Change a user's subscription plan (free | premium).
    pub async fn update_plan(
        id: web::Path<Uuid>,
        req: web::Json<UpdatePlanRequest>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        if !["free", "premium"].contains(&req.plan.as_str()) {
            return Err(AppError::Validation("Plan invalide (free | premium)".to_string()));
        }
        let row = sqlx::query_as::<_, User>(
            "UPDATE users SET plan = $2, plan_expires_at = $3, \
             plan_updated_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP \
             WHERE id = $1 RETURNING *",
        )
        .bind(*id)
        .bind(&req.plan)
        .bind(req.plan_expires_at)
        .fetch_optional(&state.db.pool)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("User {}", id)))?;
        Ok(HttpResponse::Ok().json(UserResponse::from(row)))
    }

    /// CSV export of all users with their usage metrics.
    pub async fn export_users_csv(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, AdminUserListItem>(
            &format!("{} ORDER BY u.created_at DESC", ADMIN_USER_SELECT),
        )
        .fetch_all(&state.db.pool)
        .await?;

        let esc = |s: &str| -> String {
            if s.contains([',', ';', '"', '\n', '\r']) {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        };
        let mut csv = String::from(
            "email;username;prenom;nom;classe;role;plan;email_verifie;actif;inscrit_le;dernier_login;derniere_activite;ville;pays;nb_connexions;temps_sessions_s;temps_exercices_s;exercices;epreuves;score_moyen\n",
        );
        for u in rows {
            let dt = |o: Option<chrono::DateTime<chrono::Utc>>| {
                o.map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
            };
            csv.push_str(&format!(
                "{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{};{:.1}\n",
                esc(&u.email),
                esc(&u.username),
                esc(u.first_name.as_deref().unwrap_or("")),
                esc(u.last_name.as_deref().unwrap_or("")),
                esc(&u.grade_level),
                u.role,
                u.plan.as_deref().unwrap_or("free"),
                u.email_verified,
                u.is_active,
                u.created_at.format("%Y-%m-%d"),
                dt(u.last_login_at),
                dt(u.last_seen_at),
                esc(u.last_city.as_deref().unwrap_or("")),
                esc(u.last_country.as_deref().unwrap_or("")),
                u.login_count,
                u.session_seconds,
                u.exercise_seconds,
                u.exercise_attempts,
                u.exam_attempts,
                u.average_score,
            ));
        }

        Ok(HttpResponse::Ok()
            .content_type("text/csv; charset=utf-8")
            .insert_header((
                "Content-Disposition",
                "attachment; filename=\"eliterama_utilisateurs.csv\"",
            ))
            .body(csv))
    }

    /// CSV export of the daily activity time series.
    pub async fn export_activity_csv(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let rows = sqlx::query_as::<_, AdminDayPoint>(
            r#"SELECT d.day::date AS day,
                      COALESCE(s.cnt, 0) AS signups,
                      COALESCE(l.cnt, 0) AS logins,
                      COALESCE(a.cnt, 0) AS active_users,
                      COALESCE(sess.seconds, 0) AS session_seconds
               FROM generate_series(
                        CURRENT_DATE - INTERVAL '89 days',
                        CURRENT_DATE, INTERVAL '1 day') AS d(day)
               LEFT JOIN (SELECT created_at::date AS d, COUNT(*) AS cnt FROM users GROUP BY 1) s
                   ON s.d = d.day::date
               LEFT JOIN (SELECT created_at::date AS d, COUNT(*) AS cnt
                          FROM auth_events WHERE kind = 'login' GROUP BY 1) l
                   ON l.d = d.day::date
               LEFT JOIN (
                   SELECT day, COUNT(DISTINCT user_id) AS cnt FROM (
                       SELECT user_id, last_seen_at::date AS day FROM user_sessions
                       UNION ALL SELECT user_id, created_at::date FROM exercise_attempts
                       UNION ALL SELECT user_id, started_at::date FROM exam_attempts
                   ) x GROUP BY day
               ) a ON a.day = d.day::date
               LEFT JOIN (SELECT last_seen_at::date AS d,
                          SUM(GREATEST(EXTRACT(EPOCH FROM (last_seen_at - started_at))::bigint, 0))::bigint AS seconds
                          FROM user_sessions GROUP BY 1) sess
                   ON sess.d = d.day::date
               ORDER BY day"#,
        )
        .fetch_all(&state.db.pool)
        .await?;

        let mut csv = String::from("date;inscriptions;connexions;actifs;secondes_session\n");
        for r in rows {
            csv.push_str(&format!(
                "{};{};{};{};{}\n",
                r.day, r.signups, r.logins, r.active_users, r.session_seconds
            ));
        }
        Ok(HttpResponse::Ok()
            .content_type("text/csv; charset=utf-8")
            .insert_header((
                "Content-Disposition",
                "attachment; filename=\"eliterama_activite_90j.csv\"",
            ))
            .body(csv))
    }

    pub async fn get_platform_stats(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let users = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users")
            .fetch_one(&state.db.pool)
            .await?;
        let subjects = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM subjects")
            .fetch_one(&state.db.pool)
            .await?;
        let modules = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM learning_modules")
            .fetch_one(&state.db.pool)
            .await?;
        let exercises = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM exercises")
            .fetch_one(&state.db.pool)
            .await?;
        let attempts = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM exercise_attempts")
            .fetch_one(&state.db.pool)
            .await?;

        Ok(HttpResponse::Ok().json(serde_json::json!({
            "users": users,
            "subjects": subjects,
            "modules": modules,
            "exercises": exercises,
            "exercise_attempts": attempts,
        })))
    }

    /// Import the curriculum ontology JSON into the subjects table
    pub async fn import_curriculum(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        // The curriculum file lives at the repository root
        let candidates = [
            "../eliterama_curriculum_master.json",
            "eliterama_curriculum_master.json",
            "../../eliterama_curriculum_master.json",
        ];
        let path = candidates
            .iter()
            .map(std::path::Path::new)
            .find(|p| p.exists())
            .ok_or_else(|| AppError::NotFound("eliterama_curriculum_master.json".to_string()))?
            .to_path_buf();

        let content = std::fs::read_to_string(&path)?;
        let curriculum: serde_json::Value = serde_json::from_str(&content)?;

        let mut imported = 0usize;
        let mut skipped = 0usize;

        let subjects = curriculum
            .get("core_subjects")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        for subject in subjects {
            let subject_id = subject["id"].as_str().unwrap_or_default().to_string();
            let name = subject["name"].as_str().unwrap_or_default().to_string();
            let description = subject["description"].as_str().map(String::from);

            for level in subject["levels"].as_array().cloned().unwrap_or_default() {
                let grade_level = level["grade"].as_str().unwrap_or_default().to_string();
                if grade_level.is_empty() || subject_id.is_empty() {
                    continue;
                }

                let result = sqlx::query(
                    r#"INSERT INTO subjects (subject_id, name, description, grade_level,
                           official_curriculum, eliterama_deepening, higher_education_bridge)
                       VALUES ($1, $2, $3, $4, $5, $6, $7)
                       ON CONFLICT (subject_id, grade_level) DO NOTHING"#,
                )
                .bind(&subject_id)
                .bind(&name)
                .bind(&description)
                .bind(&grade_level)
                .bind(&level["official_curriculum"])
                .bind(&level["eliterama_deepening"])
                .bind(&level["higher_education_bridge"])
                .execute(&state.db.pool)
                .await?;

                if result.rows_affected() > 0 {
                    imported += 1;
                } else {
                    skipped += 1;
                }
            }
        }

        Ok(HttpResponse::Ok().json(serde_json::json!({
            "success": true,
            "imported": imported,
            "skipped": skipped,
            "source": path.display().to_string(),
        })))
    }

    /// GET /admin/growth?days=30 — acquisition, contenus vus, rétention.
    /// Agrège page_views (tous visiteurs), users.acq_* (attribution
    /// d'inscription) et les tables d'activité existantes.
    pub async fn get_growth(
        query: web::Query<std::collections::HashMap<String, String>>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let days: i32 = query
            .get("days")
            .and_then(|d| d.parse().ok())
            .unwrap_or(30)
            .clamp(1, 365);
        let pool = &state.db.pool;

        // ---- KPIs trafic ----
        let (views, visitors) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT COUNT(*), COUNT(DISTINCT visitor_id) FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1)",
        )
        .bind(days)
        .fetch_one(pool)
        .await?;

        let signups = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM users WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1)",
        )
        .bind(days)
        .fetch_one(pool)
        .await?;

        // DAU / WAU / MAU sur les sessions heartbeat (utilisateurs connectés)
        let dau = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(DISTINCT user_id) FROM user_sessions \
             WHERE last_seen_at > CURRENT_TIMESTAMP - interval '1 day'",
        )
        .fetch_one(pool)
        .await?;
        let wau = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(DISTINCT user_id) FROM user_sessions \
             WHERE last_seen_at > CURRENT_TIMESTAMP - interval '7 days'",
        )
        .fetch_one(pool)
        .await?;
        let mau = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(DISTINCT user_id) FROM user_sessions \
             WHERE last_seen_at > CURRENT_TIMESTAMP - interval '30 days'",
        )
        .fetch_one(pool)
        .await?;

        // Utilisateurs revenus : actifs sur >= 2 jours distincts sur 7 j
        let returning_7d = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM ( \
               SELECT user_id FROM ( \
                 SELECT user_id, last_seen_at AS ts FROM user_sessions \
                 UNION ALL SELECT user_id, created_at FROM page_views WHERE user_id IS NOT NULL \
                 UNION ALL SELECT user_id, created_at FROM exercise_attempts \
                 UNION ALL SELECT user_id, created_at FROM exam_attempts \
               ) ev \
               WHERE ts > CURRENT_TIMESTAMP - interval '7 days' \
               GROUP BY user_id HAVING COUNT(DISTINCT ts::date) >= 2 \
             ) t",
        )
        .fetch_one(pool)
        .await?;

        // ---- Canaux d'acquisition (page_views + inscriptions) ----
        const CHANNEL_CASE: &str = "CASE \
            WHEN utm_medium ILIKE '%email%' OR referrer_domain ILIKE '%mail%' THEN 'Email' \
            WHEN utm_source = 'share' OR utm_medium = 'social-share' THEN 'Partage (viral)' \
            WHEN referrer_domain IS NULL THEN 'Direct' \
            WHEN referrer_domain ~* '(google|bing|yahoo|duckduckgo|qwant|ecosia|baidu|yandex|startpage)' THEN 'Recherche organique' \
            WHEN referrer_domain ~* '(facebook|instagram|tiktok|twitter|x\\.com|linkedin|whatsapp|youtube|snapchat|pinterest|reddit|threads|t\\.co|lnkd\\.in|fb\\.com)' THEN 'Réseaux sociaux' \
            ELSE 'Sites référents' END";

        let channel_views = sqlx::query_as::<_, (String, i64, i64)>(
            &format!(
                "SELECT {CHANNEL_CASE} AS channel, COUNT(DISTINCT visitor_id), COUNT(*) \
                 FROM page_views WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
                 GROUP BY 1 ORDER BY 2 DESC"
            ),
        )
        .bind(days)
        .fetch_all(pool)
        .await?;

        let channel_signups = sqlx::query_as::<_, (String, i64)>(
            &format!(
                "SELECT {CHANNEL_CASE} AS channel, COUNT(*) FROM users \
                 WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
                 GROUP BY 1"
            )
            .replace("utm_medium", "acq_medium")
            .replace("utm_source", "acq_source")
            .replace("referrer_domain", "acq_referrer"),
        )
        .bind(days)
        .fetch_all(pool)
        .await?;

        let mut chan_map: std::collections::HashMap<String, (i64, i64, i64)> =
            std::collections::HashMap::new();
        for (ch, v, w) in channel_views {
            chan_map.insert(ch, (v, w, 0));
        }
        for (ch, s) in channel_signups {
            chan_map.entry(ch).or_default().2 += s;
        }
        let mut channels: Vec<ChannelStat> = chan_map
            .into_iter()
            .map(|(channel, (visitors, vws, sgn))| ChannelStat {
                channel,
                visitors,
                views: vws,
                signups: sgn,
            })
            .collect();
        channels.sort_by(|a, b| b.visitors.cmp(&a.visitors));

        // ---- Domaines référents ----
        let ref_views = sqlx::query_as::<_, (String, i64, i64)>(
            "SELECT referrer_domain, COUNT(DISTINCT visitor_id), COUNT(*) FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
               AND referrer_domain IS NOT NULL \
             GROUP BY 1 ORDER BY 2 DESC LIMIT 15",
        )
        .bind(days)
        .fetch_all(pool)
        .await?;
        let ref_signups = sqlx::query_as::<_, (String, i64)>(
            "SELECT acq_referrer, COUNT(*) FROM users \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
               AND acq_referrer IS NOT NULL GROUP BY 1",
        )
        .bind(days)
        .fetch_all(pool)
        .await?;
        let ref_smap: std::collections::HashMap<String, i64> =
            ref_signups.into_iter().collect();
        let referrers = ref_views
            .into_iter()
            .map(|(domain, visitors, vws)| ReferrerStat {
                signups: *ref_smap.get(&domain).unwrap_or(&0),
                domain,
                visitors,
                views: vws,
            })
            .collect();

        // ---- Campagnes UTM ----
        let utm_views = sqlx::query_as::<
            _,
            (Option<String>, Option<String>, Option<String>, i64),
        >(
            "SELECT utm_source, utm_medium, utm_campaign, COUNT(DISTINCT visitor_id) \
             FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
               AND utm_source IS NOT NULL \
             GROUP BY 1,2,3 ORDER BY 4 DESC LIMIT 20",
        )
        .bind(days)
        .fetch_all(pool)
        .await?;
        let utm_signups = sqlx::query_as::<
            _,
            (Option<String>, Option<String>, Option<String>, i64),
        >(
            "SELECT acq_source, acq_medium, acq_campaign, COUNT(*) FROM users \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
               AND acq_source IS NOT NULL AND acq_source <> 'direct' \
             GROUP BY 1,2,3",
        )
        .bind(days)
        .fetch_all(pool)
        .await?;
        let utm_smap: std::collections::HashMap<(String, String, String), i64> = utm_signups
            .into_iter()
            .map(|(s, m, c, n)| {
                (
                    (
                        s.unwrap_or_default(),
                        m.unwrap_or_default(),
                        c.unwrap_or_default(),
                    ),
                    n,
                )
            })
            .collect();
        let utm = utm_views
            .into_iter()
            .map(|(s, m, c, visitors)| UtmStat {
                signups: *utm_smap
                    .get(&(
                        s.clone().unwrap_or_default(),
                        m.clone().unwrap_or_default(),
                        c.clone().unwrap_or_default(),
                    ))
                    .unwrap_or(&0),
                source: s,
                medium: m,
                campaign: c,
                visitors,
            })
            .collect();

        // ---- Contenus vus ----
        let top_pages = sqlx::query_as::<_, (String, i64, i64)>(
            "SELECT path, COUNT(*), COUNT(DISTINCT visitor_id) FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
             GROUP BY 1 ORDER BY 2 DESC LIMIT 20",
        )
        .bind(days)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(path, views, visitors)| PageStat {
            path,
            views,
            visitors,
        })
        .collect();

        let sections = sqlx::query_as::<_, (String, i64, i64)>(
            "SELECT CASE \
               WHEN path LIKE '/exercises%' THEN 'Exercices' \
               WHEN path LIKE '/exams%' THEN 'Épreuves' \
               WHEN path LIKE '/srs%' THEN 'Révisions SRS' \
               WHEN path LIKE '/learning%' OR path LIKE '/parcours%' THEN 'Parcours' \
               WHEN path LIKE '/subjects%' OR path LIKE '/matieres%' THEN 'Matières' \
               WHEN path LIKE '/niveaux%' THEN 'Niveaux' \
               WHEN path LIKE '/brevet%' OR path LIKE '/bac%' THEN 'Brevet / Bac' \
               WHEN path LIKE '/dashboard%' THEN 'Tableau de bord' \
               WHEN path LIKE '/progress%' THEN 'Progression' \
               WHEN path LIKE '/admin%' THEN 'Admin' \
               WHEN path LIKE '/login%' OR path LIKE '/register%' OR path LIKE '/forgot%' THEN 'Auth' \
               WHEN path = '/' THEN 'Accueil' \
               ELSE 'Autres' END AS section, \
             COUNT(*), COUNT(DISTINCT visitor_id) \
             FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
             GROUP BY 1 ORDER BY 2 DESC",
        )
        .bind(days)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(section, views, visitors)| SectionStat {
            section,
            views,
            visitors,
        })
        .collect();

        // ---- Devices ----
        let devices = sqlx::query_as::<_, (String, i64, i64)>(
            "SELECT COALESCE(device_type, 'desktop'), COUNT(*), COUNT(DISTINCT visitor_id) \
             FROM page_views \
             WHERE created_at > CURRENT_TIMESTAMP - make_interval(days => $1) \
             GROUP BY 1 ORDER BY 2 DESC",
        )
        .bind(days)
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(|(device_type, views, visitors)| DeviceStat {
            device_type,
            views,
            visitors,
        })
        .collect();

        // ---- Cohortes hebdomadaires (8 dernières semaines) ----
        let cohort_users = sqlx::query_as::<_, (Uuid, chrono::NaiveDate)>(
            "SELECT id, date_trunc('week', created_at)::date AS cw FROM users \
             WHERE created_at > CURRENT_TIMESTAMP - interval '8 weeks'",
        )
        .fetch_all(pool)
        .await?;
        let activity_weeks = sqlx::query_as::<_, (Uuid, chrono::NaiveDate)>(
            "SELECT DISTINCT user_id, date_trunc('week', ts)::date AS aw FROM ( \
               SELECT user_id, last_seen_at AS ts FROM user_sessions \
               UNION ALL SELECT user_id, created_at FROM page_views WHERE user_id IS NOT NULL \
               UNION ALL SELECT user_id, created_at FROM exercise_attempts \
               UNION ALL SELECT user_id, created_at FROM exam_attempts \
             ) ev WHERE user_id IS NOT NULL",
        )
        .fetch_all(pool)
        .await?;
        let mut act_map: std::collections::HashMap<Uuid, Vec<chrono::NaiveDate>> =
            std::collections::HashMap::new();
        for (uid, aw) in activity_weeks {
            act_map.entry(uid).or_default().push(aw);
        }
        let mut cohort_map: std::collections::BTreeMap<chrono::NaiveDate, (i64, i64, i64, i64)> =
            std::collections::BTreeMap::new();
        for (uid, cw) in cohort_users {
            let e = cohort_map.entry(cw).or_default();
            e.0 += 1;
            if let Some(weeks) = act_map.get(&uid) {
                let retained = |offset: i64| {
                    weeks
                        .iter()
                        .any(|aw| (*aw - cw).num_days() == offset * 7)
                };
                if retained(1) {
                    e.1 += 1;
                }
                if retained(2) {
                    e.2 += 1;
                }
                if retained(3) || retained(4) {
                    e.3 += 1;
                }
            }
        }
        let cohorts = cohort_map
            .into_iter()
            .map(|(week, (size, w1, w2, w4))| CohortStat {
                week: week.format("%d %b").to_string(),
                size,
                w1_pct: if size > 0 { (w1 as f64 / size as f64) * 100.0 } else { 0.0 },
                w2_pct: if size > 0 { (w2 as f64 / size as f64) * 100.0 } else { 0.0 },
                w4_pct: if size > 0 { (w4 as f64 / size as f64) * 100.0 } else { 0.0 },
            })
            .collect();

        Ok(HttpResponse::Ok().json(GrowthStats {
            period_days: days as i64,
            visitors,
            page_views: views,
            views_per_visitor: if visitors > 0 {
                views as f64 / visitors as f64
            } else {
                0.0
            },
            signups,
            signup_rate: if visitors > 0 {
                (signups as f64 / visitors as f64) * 100.0
            } else {
                0.0
            },
            dau,
            wau,
            mau,
            stickiness: if mau > 0 {
                (dau as f64 / mau as f64) * 100.0
            } else {
                0.0
            },
            returning_users_7d: returning_7d,
            channels,
            referrers,
            utm,
            top_pages,
            sections,
            devices,
            cohorts,
        }))
    }

    /// GET /admin/geo — origine géographique des connexions, inscriptions et
    /// pages vues : agrégats par pays, détail par département pour la France,
    /// et points ville pour les marqueurs de la carte.
    ///
    /// Les événements ne stockent que le hash de l'IP (voir ip_geo_cache) :
    /// les agrégats passent par une jointure sur ce hash.
    ///
    /// `?period=today|week|month|year|all` (calendaire, heure de Paris ;
    /// défaut `all`). « Visiteurs » = personnes uniques, comptes inscrits
    /// compris (pages vues + sessions + connexions) ; admins exclus.
    pub async fn get_geo(
        query: web::Query<std::collections::HashMap<String, String>>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let pool = &state.db.pool;
        let start = period_start_sql(query.get("period").map(String::as_str));
        let ev = person_events_sql(start);

        // Personnes uniques (dont inscrits) et pages vues par pays
        let person_rows = sqlx::query_as::<_, (String, String, i64, i64, i64)>(&format!(
            r#"WITH ev AS ({ev})
               SELECT g.country_code, MAX(g.country_name),
                      COUNT(DISTINCT ev.pkey) FILTER (WHERE ev.registered),
                      COUNT(DISTINCT ev.pkey),
                      COALESCE(SUM(ev.pv), 0)::bigint
               FROM ev JOIN ip_geo_cache g ON g.ip_hash = ev.ip_hash
               WHERE g.country_code IS NOT NULL
               GROUP BY g.country_code"#
        ))
        .fetch_all(pool)
        .await?;

        // Inscriptions et connexions par pays
        let auth_rows = sqlx::query_as::<_, (String, i64, i64)>(&format!(
            r#"SELECT g.country_code,
                      COUNT(*) FILTER (WHERE e.kind = 'register'),
                      COUNT(*) FILTER (WHERE e.kind = 'login')
               FROM auth_events e
               JOIN ip_geo_cache g ON g.ip_hash = e.ip_hash
               LEFT JOIN users u ON u.id = e.user_id
               WHERE g.country_code IS NOT NULL AND e.created_at >= {start}
                 AND u.role IS DISTINCT FROM 'admin'
               GROUP BY g.country_code"#
        ))
        .fetch_all(pool)
        .await?;

        let mut cmap: std::collections::HashMap<String, GeoCountryStat> =
            std::collections::HashMap::new();
        for (code, name, users, visitors, page_views) in person_rows {
            cmap.insert(
                code.clone(),
                GeoCountryStat {
                    code,
                    name,
                    users,
                    signups: 0,
                    logins: 0,
                    visitors,
                    page_views,
                },
            );
        }
        for (code, signups, logins) in auth_rows {
            let c = cmap.entry(code.clone()).or_insert_with(|| GeoCountryStat {
                code: code.clone(),
                name: code,
                users: 0,
                signups: 0,
                logins: 0,
                visitors: 0,
                page_views: 0,
            });
            c.signups = signups;
            c.logins = logins;
        }
        let mut countries: Vec<GeoCountryStat> = cmap.into_values().collect();
        countries.sort_by(|a, b| {
            b.visitors
                .cmp(&a.visitors)
                .then(b.page_views.cmp(&a.page_views))
                .then(a.name.cmp(&b.name))
        });

        // Départements français : mêmes agrégats, clés 01..95 / 2A / 2B / 97x
        let dept_persons = sqlx::query_as::<_, (String, String, i64, i64, i64)>(&format!(
            r#"WITH ev AS ({ev})
               SELECT g.dept_code, MAX(g.dept_name),
                      COUNT(DISTINCT ev.pkey) FILTER (WHERE ev.registered),
                      COUNT(DISTINCT ev.pkey),
                      COALESCE(SUM(ev.pv), 0)::bigint
               FROM ev JOIN ip_geo_cache g ON g.ip_hash = ev.ip_hash
               WHERE g.country_code = 'FR' AND g.dept_code IS NOT NULL
               GROUP BY g.dept_code"#
        ))
        .fetch_all(pool)
        .await?;
        let dept_signups = sqlx::query_as::<_, (String, i64)>(&format!(
            r#"SELECT g.dept_code, COUNT(*)
               FROM auth_events e
               JOIN ip_geo_cache g ON g.ip_hash = e.ip_hash
               LEFT JOIN users u ON u.id = e.user_id
               WHERE g.country_code = 'FR' AND g.dept_code IS NOT NULL
                 AND e.kind = 'register' AND e.created_at >= {start}
                 AND u.role IS DISTINCT FROM 'admin'
               GROUP BY g.dept_code"#
        ))
        .fetch_all(pool)
        .await?;

        let mut dmap: std::collections::HashMap<String, GeoDeptStat> =
            std::collections::HashMap::new();
        for (code, name, users, visitors, page_views) in dept_persons {
            dmap.insert(
                code.clone(),
                GeoDeptStat {
                    code,
                    name,
                    users,
                    signups: 0,
                    visitors,
                    page_views,
                },
            );
        }
        for (code, signups) in dept_signups {
            dmap.entry(code.clone())
                .or_insert_with(|| GeoDeptStat {
                    code: code.clone(),
                    name: code,
                    users: 0,
                    signups: 0,
                    visitors: 0,
                    page_views: 0,
                })
                .signups = signups;
        }
        let mut france: Vec<GeoDeptStat> = dmap.into_values().collect();
        france.sort_by(|a, b| b.visitors.cmp(&a.visitors).then(b.page_views.cmp(&a.page_views)));

        // Villes principales → marqueurs sur la carte
        let cities = sqlx::query_as::<_, GeoCityStat>(&format!(
            r#"WITH ev AS ({ev})
               SELECT g.city, g.country_code,
                      AVG(g.latitude)::float8 AS lat,
                      AVG(g.longitude)::float8 AS lon,
                      COUNT(DISTINCT ev.pkey) AS visitors,
                      COALESCE(SUM(ev.pv), 0)::bigint AS page_views
               FROM ev JOIN ip_geo_cache g ON g.ip_hash = ev.ip_hash
               WHERE g.city IS NOT NULL AND g.latitude IS NOT NULL
               GROUP BY g.city, g.country_code
               ORDER BY visitors DESC, page_views DESC
               LIMIT 500"#
        ))
        .fetch_all(pool)
        .await?;

        // Événements sans géoloc (IP privée, proxy, cache pas encore résolu)
        let unresolved = sqlx::query_scalar::<_, i64>(&format!(
            r#"SELECT
               (SELECT COUNT(*) FROM auth_events e
                  LEFT JOIN ip_geo_cache g ON g.ip_hash = e.ip_hash
                  WHERE g.country_code IS NULL AND e.created_at >= {start})
             + (SELECT COUNT(*) FROM page_views pv
                  LEFT JOIN ip_geo_cache g ON g.ip_hash = pv.ip_hash
                  WHERE g.country_code IS NULL AND pv.created_at >= {start})"#
        ))
        .fetch_one(pool)
        .await?;

        Ok(HttpResponse::Ok().json(GeoStats {
            countries,
            france,
            cities,
            unresolved_events: unresolved,
        }))
    }

    /// Fuseau des statistiques calendaires (jour/semaine/mois/année).
    const STATS_TZ: &str = "Europe/Paris";

    /// Début de période calendaire (heure de Paris) en expression SQL
    /// `timestamptz`. Valeurs whitelistées : interpolation sans risque.
    pub(super) fn period_start_sql(period: Option<&str>) -> &'static str {
        match period {
            Some("today") => "(date_trunc('day', now() AT TIME ZONE 'Europe/Paris') AT TIME ZONE 'Europe/Paris')",
            Some("week") => "(date_trunc('week', now() AT TIME ZONE 'Europe/Paris') AT TIME ZONE 'Europe/Paris')",
            Some("month") => "(date_trunc('month', now() AT TIME ZONE 'Europe/Paris') AT TIME ZONE 'Europe/Paris')",
            Some("year") => "(date_trunc('year', now() AT TIME ZONE 'Europe/Paris') AT TIME ZONE 'Europe/Paris')",
            _ => "'-infinity'::timestamptz",
        }
    }

    /// Activité par personne depuis `start` (expression SQL timestamptz) :
    /// pages vues (anonymes et comptes), sessions heartbeat (comptes restés
    /// sur une page sans naviguer) et connexions/inscriptions. Clé
    /// `pkey` = 'u:<user_id>' ou 'v:<visitor_id>' ; `pv` = 1 par page vue.
    /// Comptes administrateurs exclus (trafic interne).
    pub(super) fn person_events_sql(start: &str) -> String {
        format!(
            r#"SELECT CASE WHEN pv.user_id IS NOT NULL THEN 'u:' || pv.user_id::text
                          ELSE 'v:' || pv.visitor_id END AS pkey,
                     pv.user_id IS NOT NULL AS registered,
                     pv.created_at AS ts, 1 AS pv, pv.ip_hash
              FROM page_views pv LEFT JOIN users u ON u.id = pv.user_id
              WHERE pv.created_at >= {start} AND u.role IS DISTINCT FROM 'admin'
              UNION ALL
              SELECT 'u:' || s.user_id::text, TRUE, s.last_seen_at, 0, s.ip_hash
              FROM user_sessions s JOIN users u ON u.id = s.user_id
              WHERE s.last_seen_at >= {start} AND u.role <> 'admin'
              UNION ALL
              SELECT 'u:' || s.user_id::text, TRUE, s.started_at, 0, s.ip_hash
              FROM user_sessions s JOIN users u ON u.id = s.user_id
              WHERE s.started_at >= {start} AND u.role <> 'admin'
              UNION ALL
              SELECT 'u:' || e.user_id::text, TRUE, e.created_at, 0, e.ip_hash
              FROM auth_events e JOIN users u ON u.id = e.user_id
              WHERE e.kind IN ('register', 'login') AND e.created_at >= {start}
                AND u.role <> 'admin'"#
        )
    }

    /// GET /admin/live — personnes sur le site en ce moment (présence vue
    /// dans les 2 dernières minutes), avec répartition pays / départements /
    /// villes pour la surbrillance de la carte. Admins exclus.
    pub async fn get_live(
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let pool = &state.db.pool;

        // Purge des présences périmées (table minuscule, coût négligeable).
        let _ = sqlx::query(
            "DELETE FROM live_presence WHERE last_seen_at < CURRENT_TIMESTAMP - INTERVAL '1 day'",
        )
        .execute(pool)
        .await;

        let rows = sqlx::query_as::<_, LivePerson>(
            r#"SELECT p.user_id,
                      CASE WHEN u.id IS NULL THEN NULL
                           ELSE COALESCE(NULLIF(TRIM(CONCAT_WS(' ', u.first_name, u.last_name)), ''),
                                         u.username) END AS name,
                      u.grade_level,
                      p.path, p.device_type, p.last_seen_at,
                      g.city, g.country_code, g.country_name, g.dept_code,
                      g.latitude, g.longitude
               FROM live_presence p
               LEFT JOIN users u ON u.id = p.user_id
               LEFT JOIN ip_geo_cache g ON g.ip_hash = p.ip_hash AND g.country_code IS NOT NULL
               WHERE p.last_seen_at > CURRENT_TIMESTAMP - make_interval(secs => $1)
                 AND u.role IS DISTINCT FROM 'admin'
               ORDER BY p.last_seen_at DESC
               LIMIT 5000"#,
        )
        .bind(activity::LIVE_WINDOW_SECONDS as f64)
        .fetch_all(pool)
        .await?;

        let users = rows.iter().filter(|r| r.user_id.is_some()).count() as i64;
        let total = rows.len() as i64;
        let unlocated = rows.iter().filter(|r| r.country_code.is_none()).count() as i64;

        let mut countries: std::collections::HashMap<String, LiveZone> =
            std::collections::HashMap::new();
        let mut depts: std::collections::HashMap<String, LiveZone> =
            std::collections::HashMap::new();
        let mut cities: std::collections::HashMap<(String, String), LiveCity> =
            std::collections::HashMap::new();
        for r in &rows {
            let registered = r.user_id.is_some() as i64;
            let Some(cc) = r.country_code.clone() else { continue };
            let z = countries.entry(cc.clone()).or_insert_with(|| LiveZone {
                code: cc.clone(),
                name: r.country_name.clone().unwrap_or_else(|| cc.clone()),
                users: 0,
                visitors: 0,
            });
            z.users += registered;
            z.visitors += 1 - registered;
            if let (Some(d), true) = (r.dept_code.clone(), cc == "FR") {
                let z = depts.entry(d.clone()).or_insert_with(|| LiveZone {
                    code: d.clone(),
                    name: d,
                    users: 0,
                    visitors: 0,
                });
                z.users += registered;
                z.visitors += 1 - registered;
            }
            if let (Some(city), Some(lat), Some(lon)) = (r.city.clone(), r.latitude, r.longitude) {
                cities
                    .entry((city.clone(), cc.clone()))
                    .or_insert_with(|| LiveCity {
                        city,
                        country_code: cc.clone(),
                        lat,
                        lon,
                        count: 0,
                    })
                    .count += 1;
            }
        }
        let by_total = |a: &LiveZone, b: &LiveZone| {
            (b.users + b.visitors).cmp(&(a.users + a.visitors)).then(a.name.cmp(&b.name))
        };
        let mut countries: Vec<LiveZone> = countries.into_values().collect();
        countries.sort_by(by_total);
        let mut departments: Vec<LiveZone> = depts.into_values().collect();
        departments.sort_by(by_total);
        let mut cities: Vec<LiveCity> = cities.into_values().collect();
        cities.sort_by(|a, b| b.count.cmp(&a.count).then(a.city.cmp(&b.city)));

        Ok(HttpResponse::Ok().json(LiveStats {
            window_seconds: activity::LIVE_WINDOW_SECONDS,
            total,
            users,
            visitors: total - users,
            unlocated,
            countries,
            departments,
            cities,
            people: rows.into_iter().take(100).collect(),
        }))
    }

    /// GET /admin/audience?granularity=day|week|month|year — personnes
    /// uniques (visiteurs anonymes + comptes inscrits) : aujourd'hui, cette
    /// semaine, ce mois, cette année (calendaire, heure de Paris) et série
    /// historique (30 jours / 12 semaines / 12 mois / 5 ans).
    pub async fn get_audience(
        query: web::Query<std::collections::HashMap<String, String>>,
        http_req: HttpRequest,
        state: web::Data<AppState>,
    ) -> Result<impl Responder> {
        require_admin(&http_req, &state).await?;
        let pool = &state.db.pool;

        let ev = person_events_sql(&format!(
            "LEAST({}, {})",
            period_start_sql(Some("week")),
            period_start_sql(Some("year"))
        ));
        let (d, w, m, y) = (
            period_start_sql(Some("today")),
            period_start_sql(Some("week")),
            period_start_sql(Some("month")),
            period_start_sql(Some("year")),
        );
        let row = sqlx::query_as::<_, (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64)>(
            &format!(
                r#"WITH ev AS ({ev})
                   SELECT
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {d}),
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {d} AND registered),
                     COALESCE(SUM(pv) FILTER (WHERE ts >= {d}), 0)::bigint,
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {w}),
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {w} AND registered),
                     COALESCE(SUM(pv) FILTER (WHERE ts >= {w}), 0)::bigint,
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {m}),
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {m} AND registered),
                     COALESCE(SUM(pv) FILTER (WHERE ts >= {m}), 0)::bigint,
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {y}),
                     COUNT(DISTINCT pkey) FILTER (WHERE ts >= {y} AND registered),
                     COALESCE(SUM(pv) FILTER (WHERE ts >= {y}), 0)::bigint
                   FROM ev"#
            ),
        )
        .fetch_one(pool)
        .await?;
        let period = |key: &str, visitors: i64, registered: i64, page_views: i64| AudiencePeriod {
            key: key.to_string(),
            visitors,
            registered,
            anonymous: visitors - registered,
            page_views,
        };
        let periods = vec![
            period("today", row.0, row.1, row.2),
            period("week", row.3, row.4, row.5),
            period("month", row.6, row.7, row.8),
            period("year", row.9, row.10, row.11),
        ];

        let (granularity, unit, buckets) = match query.get("granularity").map(String::as_str) {
            Some("week") => ("week", "week", 12),
            Some("month") => ("month", "month", 12),
            Some("year") => ("year", "year", 5),
            _ => ("day", "day", 30),
        };
        let ev = person_events_sql(&format!(
            "((SELECT MIN(b) FROM buckets) AT TIME ZONE '{STATS_TZ}')"
        ));
        let series = sqlx::query_as::<_, AudiencePoint>(&format!(
            r#"WITH buckets AS (
                   SELECT generate_series(
                       date_trunc('{unit}', now() AT TIME ZONE '{STATS_TZ}') - interval '{back} {unit}',
                       date_trunc('{unit}', now() AT TIME ZONE '{STATS_TZ}'),
                       interval '1 {unit}') AS b
               ),
               ev AS ({ev})
               SELECT bk.b::date AS bucket,
                      COUNT(DISTINCT ev.pkey) AS visitors,
                      COUNT(DISTINCT ev.pkey) FILTER (WHERE ev.registered) AS registered,
                      COALESCE(SUM(ev.pv), 0)::bigint AS page_views
               FROM buckets bk
               LEFT JOIN ev ON date_trunc('{unit}', ev.ts AT TIME ZONE '{STATS_TZ}') = bk.b
               GROUP BY bk.b
               ORDER BY bk.b"#,
            back = buckets - 1,
        ))
        .fetch_all(pool)
        .await?;

        Ok(HttpResponse::Ok().json(AudienceStats {
            timezone: STATS_TZ.to_string(),
            periods,
            granularity: granularity.to_string(),
            series,
        }))
    }
}

/// Configure all API routes
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/v1")
            // Authentication routes
            .service(
                web::scope("/auth")
                    .route("/register", web::post().to(auth::register))
                    .route("/login", web::post().to(auth::login))
                    .route("/me", web::get().to(auth::get_current_user))
                    .route("/refresh", web::post().to(auth::refresh_token))
                    .route("/verify-email", web::post().to(auth::verify_email))
                    .route("/resend-verification", web::post().to(auth::resend_verification))
                    .route("/forgot-password", web::post().to(auth::forgot_password))
                    .route("/reset-password", web::post().to(auth::reset_password))
                    .route("/change-password", web::post().to(auth::change_password))
                    .route("/me", web::put().to(auth::update_profile))
                    .route("/me/avatar", web::put().to(auth::update_avatar))
                    .route("/me/preferences", web::put().to(auth::update_preferences))
                    .route("/me/reset-progress", web::post().to(auth::reset_progress))
                    // OAuth social (Google / Microsoft)
                    .route("/oauth/providers", web::get().to(oauth::providers))
                    .route("/oauth/{provider}/start", web::get().to(oauth::start))
                    .route("/oauth/{provider}", web::post().to(oauth::exchange))
            )
            // Subjects routes
            .service(
                web::scope("/subjects")
                    .route("", web::get().to(subjects::list_subjects))
                    .route("", web::post().to(subjects::create_subject))
                    .route("/{id}", web::get().to(subjects::get_subject))
                    .route("/{id}", web::put().to(subjects::update_subject))
                    .route("/{id}", web::delete().to(subjects::delete_subject))
                    .route("/grade/{grade_level}", web::get().to(subjects::get_subjects_by_grade))
            )
            // Learning modules routes
            .service(
                web::scope("/modules")
                    .route("", web::get().to(modules::list_modules))
                    .route("", web::post().to(modules::create_module))
                    .route("/{id}", web::get().to(modules::get_module))
                    .route("/{id}", web::put().to(modules::update_module))
                    .route("/{id}", web::delete().to(modules::delete_module))
                    .route("/subject/{subject_id}", web::get().to(modules::get_modules_by_subject))
                    .route("/{id}/media", web::get().to(modules::get_module_media))
                    .route("/{id}/media", web::post().to(modules::upsert_module_media))
                    .route("/{id}/media/{media_id}", web::delete().to(modules::delete_module_media))
            )
            // User progress routes
            .service(
                web::scope("/progress")
                    .route("", web::get().to(progress::get_user_progress))
                    .route("/subject/{subject_id}", web::get().to(progress::get_subject_progress))
                    .route("/module/{module_id}", web::get().to(progress::get_module_progress))
                    .route("/dashboard", web::get().to(progress::get_progress_dashboard))
            )
            // SRS (Spaced Repetition System) routes
            .service(
                web::scope("/srs")
                    .route("/due", web::get().to(srs::get_due_items))
                    .route("/review", web::post().to(srs::submit_review))
                    .route("/items", web::get().to(srs::get_user_items))
                    .route("/items", web::post().to(srs::create_item))
                    .route("/items/{item_id}", web::delete().to(srs::delete_item))
                    .route("/statistics", web::get().to(srs::get_statistics))
            )
            // Exercises routes (static segments before /{id} to avoid shadowing)
            .service(
                web::scope("/exercises")
                    .route("/attempts", web::get().to(exercises::get_user_attempts))
                    .route("/module/{module_id}", web::get().to(exercises::get_exercises_by_module))
                    .route("", web::get().to(exercises::list_exercises))
                    .route("", web::post().to(exercises::create_exercise))
                    .route("/{id}", web::get().to(exercises::get_exercise))
                    .route("/{id}", web::put().to(exercises::update_exercise))
                    .route("/{id}", web::delete().to(exercises::delete_exercise))
                    .route("/{id}/attempt", web::post().to(exercises::submit_attempt))
            )
            // Exams routes (static segments before /{id})
            .service(
                web::scope("/exams")
                    .route("/attempts", web::get().to(exams::get_attempts))
                    .route("/attempts/{attempt_id}/grade", web::post().to(exams::grade_attempt))
                    .route("", web::get().to(exams::list_exams))
                    .route("/{id}", web::get().to(exams::get_exam))
                    .route("/{id}/start", web::post().to(exams::start_attempt))
                    .route("/{id}/submit", web::post().to(exams::submit_attempt))
                    .route("/{id}/correction", web::get().to(exams::get_correction))
            )
            // Activity tracking (heartbeat + page views)
            .service(
                web::scope("/activity")
                    .route("/heartbeat", web::post().to(activity::heartbeat))
                    .route("/pageview", web::post().to(activity::pageview))
                    .route("/ping", web::post().to(activity::ping))
                    .route("/location", web::post().to(activity::share_location))
            )
            // Student messages (admin recommendations)
            .service(
                web::scope("/messages")
                    .route("", web::get().to(messages::list_my_messages))
                    .route("/unread-count", web::get().to(messages::unread_count))
                    .route("/{id}/read", web::post().to(messages::mark_read))
                    .route("/read-all", web::post().to(messages::mark_all_read))
            )
            // Admin routes
            .service(
                web::scope("/admin")
                    .route("/users", web::get().to(admin::list_users))
                    .route("/users/{id}", web::get().to(admin::get_user))
                    .route("/users/{id}", web::put().to(admin::update_user))
                    .route("/users/{id}", web::delete().to(admin::delete_user))
                    .route("/users/{id}/detail", web::get().to(admin::get_user_detail))
                    .route("/users/{id}/message", web::post().to(admin::send_message))
                    .route("/users/{id}/plan", web::put().to(admin::update_plan))
                    .route("/overview", web::get().to(admin::get_overview))
                    .route("/timeseries", web::get().to(admin::get_timeseries))
                    .route("/subscriptions", web::get().to(admin::get_subscription_stats))
                    .route("/growth", web::get().to(admin::get_growth))
                    .route("/geo", web::get().to(admin::get_geo))
                    .route("/live", web::get().to(admin::get_live))
                    .route("/audience", web::get().to(admin::get_audience))
                    .route("/export/users.csv", web::get().to(admin::export_users_csv))
                    .route("/export/activity.csv", web::get().to(admin::export_activity_csv))
                    .route("/stats", web::get().to(admin::get_platform_stats))
                    .route("/import/curriculum", web::post().to(admin::import_curriculum))
            )
    );
}

#[cfg(test)]
mod geo_ip_tests {
    use super::{edge_ip, netlify_client_ip, netlify_signature_valid};
    use actix_web::test::TestRequest;

    const SECRET: &str = "test-netlify-proxy-secret-0123456789";

    fn nf_sign(secret: &str, iss: &str, exp_offset: i64) -> String {
        let exp = chrono::Utc::now().timestamp() + exp_offset;
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &serde_json::json!({ "iss": iss, "exp": exp, "deploy_context": "production",
                                 "site_url": "https://eliterama.fr" }),
            &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    fn signed_req(token: &str) -> actix_web::HttpRequest {
        TestRequest::default()
            .insert_header(("x-nf-sign", token))
            .to_http_request()
    }

    #[test]
    fn signature_valid_when_secret_matches() {
        assert!(netlify_signature_valid(&signed_req(&nf_sign(SECRET, "netlify", 300)), Some(SECRET)));
    }

    #[test]
    fn signature_rejected_on_wrong_secret_issuer_or_expiry() {
        assert!(!netlify_signature_valid(&signed_req(&nf_sign("other-secret-xxxxxxxxxxxxxxxxxxxx", "netlify", 300)), Some(SECRET)));
        assert!(!netlify_signature_valid(&signed_req(&nf_sign(SECRET, "evil", 300)), Some(SECRET)));
        assert!(!netlify_signature_valid(&signed_req(&nf_sign(SECRET, "netlify", -3600)), Some(SECRET)));
        assert!(!netlify_signature_valid(&signed_req("garbage"), Some(SECRET)));
    }

    #[test]
    fn signature_ignored_without_secret_or_header() {
        // Secret non configuré : jamais de confiance, même avec un jeton.
        assert!(!netlify_signature_valid(&signed_req(&nf_sign(SECRET, "netlify", 300)), None));
        assert!(!netlify_signature_valid(&TestRequest::default().to_http_request(), Some(SECRET)));
    }

    // Requête proxifiée par Netlify : Railway voit le nœud Netlify dans XFF,
    // l'IP réelle du visiteur est dans X-Nf-Client-Connection-Ip.
    #[test]
    fn netlify_header_gives_visitor_ip() {
        let req = TestRequest::default()
            .insert_header(("x-forwarded-for", "3.120.0.10"))
            .insert_header(("x-nf-client-connection-ip", "90.12.34.56"))
            .to_http_request();
        assert_eq!(netlify_client_ip(&req).as_deref(), Some("90.12.34.56"));
        assert_eq!(edge_ip(&req), "3.120.0.10");
    }

    #[test]
    fn netlify_header_ipv6_and_whitespace() {
        let req = TestRequest::default()
            .insert_header(("x-nf-client-connection-ip", " 2a01:cb00:1234::1 "))
            .to_http_request();
        assert_eq!(netlify_client_ip(&req).as_deref(), Some("2a01:cb00:1234::1"));
    }

    #[test]
    fn netlify_header_rejects_private_or_garbage() {
        for v in ["10.0.0.1", "100.64.0.114", "127.0.0.1", "not-an-ip", ""] {
            let req = TestRequest::default()
                .insert_header(("x-nf-client-connection-ip", v))
                .to_http_request();
            assert_eq!(netlify_client_ip(&req), None, "value {v:?}");
        }
    }

    // Accès direct (sans Netlify) : comportement inchangé.
    #[test]
    fn without_netlify_falls_back_to_first_public_xff() {
        let req = TestRequest::default()
            .insert_header(("x-forwarded-for", "10.0.0.2, 81.2.69.160, 3.120.0.10"))
            .to_http_request();
        assert_eq!(netlify_client_ip(&req), None);
        assert_eq!(edge_ip(&req), "81.2.69.160");
    }

    #[test]
    fn no_headers_private_peer_gives_empty() {
        let req = TestRequest::default()
            .peer_addr("127.0.0.1:5000".parse().unwrap())
            .to_http_request();
        assert_eq!(edge_ip(&req), "");
    }
}
