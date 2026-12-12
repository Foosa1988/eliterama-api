//! User model for ELITERAMA

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use chrono::{DateTime, Utc};

/// User data structure
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub password_hash: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub grade_level: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub is_active: bool,
    pub role: String,
    pub email_verified: bool,
    pub last_login_at: Option<DateTime<Utc>>,
    pub plan: Option<String>,
    pub plan_expires_at: Option<DateTime<Utc>>,
    pub plan_updated_at: Option<DateTime<Utc>>,
    /// Photo de profil (data URI image, redimensionnée côté client).
    pub avatar_url: Option<String>,
    /// Préférences UI persistées (thème, langue, notifications).
    pub preferences: serde_json::Value,
}

/// Acquisition context sent by the browser at signup (first touch).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignupAttribution {
    pub visitor_id: Option<String>,
    pub referrer: Option<String>,
    pub utm_source: Option<String>,
    pub utm_medium: Option<String>,
    pub utm_campaign: Option<String>,
}

/// User creation request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub email: String,
    pub username: String,
    pub password: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub grade_level: String,
    pub attribution: Option<SignupAttribution>,
}

/// User update request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    pub email: Option<String>,
    pub username: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub grade_level: Option<String>,
    pub is_active: Option<bool>,
}

/// User login request
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
}

/// User authentication response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub user: UserResponse,
    pub token: String,
    pub expires_in: i64,
}

/// User public response (without sensitive data)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub grade_level: String,
    pub role: String,
    pub email_verified: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    pub plan: Option<String>,
    pub plan_expires_at: Option<DateTime<Utc>>,
    pub avatar_url: Option<String>,
    pub preferences: serde_json::Value,
}

/// Convert User to UserResponse
impl From<User> for UserResponse {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            email: user.email,
            username: user.username,
            first_name: user.first_name,
            last_name: user.last_name,
            grade_level: user.grade_level,
            role: user.role,
            email_verified: user.email_verified,
            created_at: user.created_at,
            last_login_at: user.last_login_at,
            plan: user.plan,
            plan_expires_at: user.plan_expires_at,
            avatar_url: user.avatar_url,
            preferences: user.preferences,
        }
    }
}

/// User roles
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum UserRole {
    Student,
    Teacher,
    Admin,
}

impl From<String> for UserRole {
    fn from(s: String) -> Self {
        match s.to_lowercase().as_str() {
            "teacher" => UserRole::Teacher,
            "admin" => UserRole::Admin,
            _ => UserRole::Student,
        }
    }
}

impl From<UserRole> for String {
    fn from(role: UserRole) -> Self {
        match role {
            UserRole::Student => "student".to_string(),
            UserRole::Teacher => "teacher".to_string(),
            UserRole::Admin => "admin".to_string(),
        }
    }
}

// =====================================================================
// ADMIN ANALYTICS
// =====================================================================

/// Enriched user row for the admin dashboard list.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AdminUserListItem {
    pub id: Uuid,
    pub email: String,
    pub username: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub grade_level: String,
    pub role: String,
    pub email_verified: bool,
    pub is_active: bool,
    pub plan: Option<String>,
    pub plan_expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub last_login_at: Option<DateTime<Utc>>,
    /// Most recent heartbeat seen (real activity, incl. non-login visits).
    pub last_seen_at: Option<DateTime<Utc>>,
    pub login_count: i64,
    /// Total usage time from session heartbeats (seconds).
    pub session_seconds: i64,
    /// Total time spent solving exercises (seconds).
    pub exercise_seconds: i64,
    pub exercise_attempts: i64,
    pub exam_attempts: i64,
    pub average_score: f64,
    /// Dernière ville géolocalisée (peut être NULL — pas d'IP connue).
    pub last_city: Option<String>,
    /// Dernier pays géolocalisé.
    pub last_country: Option<String>,
    pub avatar_url: Option<String>,
}

/// Auth event row (register / login / login_failed).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AuthEvent {
    pub id: Uuid,
    pub user_id: Option<Uuid>,
    pub kind: String,
    pub created_at: DateTime<Utc>,
}

/// Usage session built from frontend heartbeats.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct UserSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub started_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub page_views: i32,
    pub last_path: Option<String>,
}

/// Platform-level KPIs for the admin overview.
#[derive(Debug, Clone, Serialize)]
pub struct AdminOverview {
    pub total_users: i64,
    pub verified_users: i64,
    pub signups_7d: i64,
    pub signups_30d: i64,
    pub logins_30d: i64,
    pub active_today: i64,
    pub active_7d: i64,
    pub active_30d: i64,
    pub usage_seconds_30d: i64,
    pub exercise_attempts_30d: i64,
    pub exam_attempts_30d: i64,
}

/// One point of a daily admin time series.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AdminDayPoint {
    pub day: chrono::NaiveDate,
    pub signups: i64,
    pub logins: i64,
    pub active_users: i64,
    pub session_seconds: i64,
}

/// Recent exercise attempt in the admin user detail.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AdminAttemptItem {
    pub exercise_title: String,
    pub subject_name: String,
    pub score: Option<f64>,
    pub is_correct: Option<bool>,
    pub time_spent_seconds: Option<i32>,
    pub created_at: DateTime<Utc>,
}

/// Subject progress row in the admin user detail.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AdminSubjectProgress {
    pub subject_name: String,
    pub completion_percentage: f64,
    pub mastery_level: Option<String>,
    pub last_accessed: DateTime<Utc>,
}

/// A message sent by an admin to a user.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserMessage {
    pub id: Uuid,
    pub user_id: Uuid,
    pub author_id: Option<Uuid>,
    pub kind: String,
    pub title: Option<String>,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub read_at: Option<DateTime<Utc>>,
}

/// Request body for POST /admin/users/{id}/message.
#[derive(Debug, Clone, Deserialize)]
pub struct SendMessageRequest {
    pub title: Option<String>,
    pub body: String,
    pub kind: Option<String>,
}

/// Request body for PUT /admin/users/{id}/plan.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdatePlanRequest {
    pub plan: String, // 'free' | 'premium'
    pub plan_expires_at: Option<DateTime<Utc>>,
}

/// Subscription funnel stats for the admin "Abonnements" tab.
#[derive(Debug, Clone, Serialize)]
pub struct SubscriptionStats {
    pub total_users: i64,
    pub free_users: i64,
    pub premium_users: i64,
    pub premium_active: i64,
    pub premium_expired: i64,
    pub premium_expiring_30d: i64,
    pub conversion_rate: f64,
    pub unverified_users: i64,
    pub inactive_30d: i64,
    pub by_grade: Vec<GradePlanCount>,
}

/// Plan distribution for one grade level.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct GradePlanCount {
    pub grade_level: String,
    pub total: i64,
    pub premium: i64,
}
// =====================================================================
// GROWTH ANALYTICS (admin "Croissance" tab)
// =====================================================================

/// Traffic + retention payload for GET /admin/growth.
#[derive(Debug, Clone, Serialize)]
pub struct GrowthStats {
    pub period_days: i64,
    // KPIs
    pub visitors: i64,
    pub page_views: i64,
    pub views_per_visitor: f64,
    pub signups: i64,
    pub signup_rate: f64,
    pub dau: i64,
    pub wau: i64,
    pub mau: i64,
    pub stickiness: f64,           // DAU / MAU
    pub returning_users_7d: i64,   // users with activity >= 2 distinct days this week
    // Breakdowns
    pub channels: Vec<ChannelStat>,
    pub referrers: Vec<ReferrerStat>,
    pub utm: Vec<UtmStat>,
    pub top_pages: Vec<PageStat>,
    pub sections: Vec<SectionStat>,
    pub devices: Vec<DeviceStat>,
    pub cohorts: Vec<CohortStat>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChannelStat {
    pub channel: String,
    pub visitors: i64,
    pub views: i64,
    pub signups: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReferrerStat {
    pub domain: String,
    pub visitors: i64,
    pub views: i64,
    pub signups: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UtmStat {
    pub source: Option<String>,
    pub medium: Option<String>,
    pub campaign: Option<String>,
    pub visitors: i64,
    pub signups: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PageStat {
    pub path: String,
    pub views: i64,
    pub visitors: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionStat {
    pub section: String,
    pub views: i64,
    pub visitors: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceStat {
    pub device_type: String,
    pub views: i64,
    pub visitors: i64,
}

/// Weekly signup cohort: share of users still active W+1 / W+2 / W+4.
#[derive(Debug, Clone, Serialize)]
pub struct CohortStat {
    pub week: String,
    pub size: i64,
    pub w1_pct: f64,
    pub w2_pct: f64,
    pub w4_pct: f64,
}

// =====================================================================
// GEO ANALYTICS (carte admin — origine des connexions / inscriptions)
// =====================================================================

/// Agrégat par pays : comptes uniques, inscriptions, logins, trafic.
#[derive(Debug, Clone, Serialize)]
pub struct GeoCountryStat {
    pub code: String, // ISO 3166-1 alpha-2
    pub name: String,
    pub users: i64,
    pub signups: i64,
    pub logins: i64,
    pub visitors: i64,
    pub page_views: i64,
}

/// Agrégat par département français (codes 01..95, 2A/2B, 971..976).
#[derive(Debug, Clone, Serialize)]
pub struct GeoDeptStat {
    pub code: String,
    pub name: String,
    pub users: i64,
    pub signups: i64,
    pub visitors: i64,
    pub page_views: i64,
}

/// Point ville pour les marqueurs de la carte zoomée.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct GeoCityStat {
    pub city: String,
    pub country_code: String,
    pub lat: f64,
    pub lon: f64,
    pub visitors: i64,
    pub page_views: i64,
}

/// Personne en ligne (présence vue dans la fenêtre live).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LivePerson {
    pub user_id: Option<Uuid>,
    /// Prénom Nom (ou pseudo) pour un compte ; None pour un visiteur anonyme.
    pub name: Option<String>,
    pub grade_level: Option<String>,
    pub path: Option<String>,
    pub device_type: Option<String>,
    pub last_seen_at: DateTime<Utc>,
    pub city: Option<String>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub dept_code: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Compteur live par zone (pays ou département).
#[derive(Debug, Clone, Serialize)]
pub struct LiveZone {
    pub code: String,
    pub name: String,
    pub users: i64,
    pub visitors: i64,
}

/// Compteur live par ville (marqueur pulsé sur la carte).
#[derive(Debug, Clone, Serialize)]
pub struct LiveCity {
    pub city: String,
    pub country_code: String,
    pub lat: f64,
    pub lon: f64,
    pub count: i64,
}

/// Payload de GET /admin/live.
#[derive(Debug, Clone, Serialize)]
pub struct LiveStats {
    pub window_seconds: i32,
    pub total: i64,
    /// Comptes connectés.
    pub users: i64,
    /// Visiteurs non connectés.
    pub visitors: i64,
    /// Personnes en ligne sans géoloc (IP pas encore résolue, privée…).
    pub unlocated: i64,
    pub countries: Vec<LiveZone>,
    pub departments: Vec<LiveZone>,
    pub cities: Vec<LiveCity>,
    /// Les 100 présences les plus récentes.
    pub people: Vec<LivePerson>,
}

/// Visiteurs uniques sur une période calendaire (heure de Paris).
#[derive(Debug, Clone, Serialize)]
pub struct AudiencePeriod {
    /// today | week | month | year
    pub key: String,
    pub visitors: i64,
    pub registered: i64,
    pub anonymous: i64,
    pub page_views: i64,
}

/// Point de la série d'audience (jour, semaine, mois ou année).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AudiencePoint {
    pub bucket: chrono::NaiveDate,
    pub visitors: i64,
    pub registered: i64,
    pub page_views: i64,
}

/// Payload de GET /admin/audience.
#[derive(Debug, Clone, Serialize)]
pub struct AudienceStats {
    pub timezone: String,
    pub periods: Vec<AudiencePeriod>,
    pub granularity: String,
    pub series: Vec<AudiencePoint>,
}

/// Payload de GET /admin/geo.
#[derive(Debug, Clone, Serialize)]
pub struct GeoStats {
    pub countries: Vec<GeoCountryStat>,
    pub france: Vec<GeoDeptStat>,
    pub cities: Vec<GeoCityStat>,
    /// Événements non localisés (IP privée, cache pas encore résolu, etc.).
    pub unresolved_events: i64,
}
