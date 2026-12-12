//! Géolocalisation des événements (connexions, inscriptions, pages vues).
//!
//! L'IP brute n'est jamais stockée : les événements retiennent un hash
//! SHA-256 salé (JWT_SECRET) de l'IP, et `ip_geo_cache` associe ce hash à
//! une géoloc approximative — pays/région/ville via ipwho.is (HTTPS, sans
//! clé), département via geo.api.gouv.fr (reverse lat/lon → commune →
//! département) quand l'IP est en France.
//!
//! `track` est non bloquant : il rend le hash à insérer dans la ligne
//! d'événement et lance la résolution en tâche de fond si le cache est
//! périmé (succès : 30 j, échec : 1 j — anti-harcèlement des APIs).

use sha2::{Digest, Sha256};
use sqlx::{Pool, Postgres};
use std::sync::LazyLock;

static HTTP: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .user_agent("eliterama-geo/1.0")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
});

// Résolutions en cours — évite de dupliquer les appels externes quand
// plusieurs événements de la même IP arrivent en rafale.
static IN_FLIGHT: LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

// Résolutions récentes — le heartbeat tourne en continu pour chaque
// utilisateur connecté ; sans ce court-circuit, chaque ping ferait un
// SELECT sur le cache alors que la géoloc est déjà à jour.
const RESOLVED_TTL: std::time::Duration = std::time::Duration::from_secs(300);
static RESOLVED: LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
> = LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// SHA-256 hex de `sel:ip` — pseudonyme stable reliant les événements au
/// cache sans exposer l'IP en clair.
pub fn hash_ip(ip: &str, salt: &str) -> String {
    let mut h = Sha256::new();
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(ip.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// Les IPs privées/loopback/CGNAT ne sont pas géolocalisables.
pub fn is_public_ip(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            let o = v4.octets();
            !(o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || o[0] >= 224)
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
        Err(_) => false,
    }
}

/// Rend le `ip_hash` à stocker sur l'événement (None pour les IPs non
/// publiques). Déclenche la résolution en tâche de fond si nécessaire.
pub fn track(pool: Pool<Postgres>, salt: String, ip: &str) -> Option<String> {
    if !is_public_ip(ip) {
        return None;
    }
    let hash = hash_ip(ip, &salt);
    {
        let r = RESOLVED.lock().unwrap_or_else(|e| e.into_inner());
        if r.get(&hash).is_some_and(|t| t.elapsed() < RESOLVED_TTL) {
            return Some(hash); // déjà résolu il y a moins de 5 min
        }
    }
    {
        let mut g = IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner());
        if !g.insert(hash.clone()) {
            return Some(hash); // résolution déjà en vol pour cette IP
        }
    }
    let h = hash.clone();
    let ip = ip.to_string();
    tokio::spawn(async move {
        match resolve_and_cache(&pool, &ip, &h).await {
            Ok(()) => {
                RESOLVED
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(h.clone(), std::time::Instant::now());
            }
            Err(e) => log::warn!("geo lookup failed for an IP: {}", e),
        }
        IN_FLIGHT.lock().unwrap_or_else(|e| e.into_inner()).remove(&h);
    });
    Some(hash)
}

// Nœuds proxy déjà marqués par cette instance — un seul UPSERT par IP.
static PROXIES_MARKED: LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    LazyLock::new(|| std::sync::Mutex::new(std::collections::HashSet::new()));

/// Marque l'IP d'un proxy (nœud Netlify) dans `ip_geo_cache` : sa géoloc
/// est effacée et ne sera plus jamais résolue. Les événements enregistrés
/// avec ce hash (avant la lecture de X-Nf-Client-Connection-Ip) sortent
/// ainsi des statistiques au lieu d'apparaître tous à la ville du proxy.
pub fn mark_proxy(pool: Pool<Postgres>, salt: String, ip: &str) {
    if !is_public_ip(ip) {
        return;
    }
    let hash = hash_ip(ip, &salt);
    if !PROXIES_MARKED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(hash.clone())
    {
        return;
    }
    tokio::spawn(async move {
        let res = sqlx::query(
            r#"INSERT INTO ip_geo_cache (ip_hash, is_proxy, resolved_at)
               VALUES ($1, TRUE, CURRENT_TIMESTAMP)
               ON CONFLICT (ip_hash) DO UPDATE SET
                 is_proxy = TRUE,
                 country_code = NULL, country_name = NULL, region_name = NULL,
                 city = NULL, latitude = NULL, longitude = NULL,
                 dept_code = NULL, dept_name = NULL,
                 resolved_at = CURRENT_TIMESTAMP
               WHERE NOT ip_geo_cache.is_proxy AND ip_geo_cache.source <> 'gps'"#,
        )
        .bind(&hash)
        .execute(&pool)
        .await;
        if let Err(e) = res {
            log::warn!("geo: failed to mark proxy IP: {}", e);
            // Retentera à la prochaine requête proxifiée.
            PROXIES_MARKED
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&hash);
        }
    });
}

#[derive(Debug, serde::Deserialize)]
struct IpWho {
    success: bool,
    country: Option<String>,
    country_code: Option<String>,
    region: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Debug, serde::Deserialize)]
struct GouvCommune {
    nom: Option<String>,
    #[serde(rename = "codeDepartement")]
    code_departement: Option<String>,
    departement: Option<GouvDepartement>,
}

#[derive(Debug, serde::Deserialize)]
struct GouvDepartement {
    code: Option<String>,
    nom: Option<String>,
}

async fn resolve_and_cache(pool: &Pool<Postgres>, ip: &str, ip_hash: &str) -> Result<(), String> {
    // Déjà résolu récemment ? (succès : 30 j — les géolocs bougent peu ;
    // échec : 1 j — on retente sans marteler le service). Un proxy connu
    // n'est jamais résolu, pas plus qu'une position 'gps' partagée par
    // l'utilisateur (exacte, prioritaire sur l'approximation IP).
    let fresh = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM ip_geo_cache WHERE ip_hash = $1 AND \
         (is_proxy OR source = 'gps' OR CASE WHEN country_code IS NULL THEN resolved_at > NOW() - INTERVAL '1 day' \
               ELSE resolved_at > NOW() - INTERVAL '30 days' END))",
    )
    .bind(ip_hash)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    if fresh {
        return Ok(());
    }

    let row = lookup_ipwho(ip).await.unwrap_or(IpWho {
        success: false,
        country: None,
        country_code: None,
        region: None,
        city: None,
        latitude: None,
        longitude: None,
    });

    // Département : reverse géocodage lat/lon → commune → département
    // (uniquement pour les IPs françaises).
    let mut dept_code = None;
    let mut dept_name = None;
    if row.country_code.as_deref() == Some("FR") {
        if let (Some(lat), Some(lon)) = (row.latitude, row.longitude) {
            let (code, name) = lookup_departement(lat, lon).await;
            dept_code = code;
            dept_name = name;
        }
    }

    sqlx::query(
        r#"INSERT INTO ip_geo_cache
           (ip_hash, country_code, country_name, region_name, city,
            latitude, longitude, dept_code, dept_name, resolved_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,CURRENT_TIMESTAMP)
           ON CONFLICT (ip_hash) DO UPDATE SET
             country_code = EXCLUDED.country_code,
             country_name = EXCLUDED.country_name,
             region_name = EXCLUDED.region_name,
             city = EXCLUDED.city,
             latitude = EXCLUDED.latitude,
             longitude = EXCLUDED.longitude,
             dept_code = EXCLUDED.dept_code,
             dept_name = EXCLUDED.dept_name,
             resolved_at = CURRENT_TIMESTAMP
           WHERE NOT ip_geo_cache.is_proxy AND ip_geo_cache.source <> 'gps'"#,
    )
    .bind(ip_hash)
    .bind(row.country_code)
    .bind(row.country)
    .bind(row.region)
    .bind(row.city)
    .bind(row.latitude)
    .bind(row.longitude)
    .bind(dept_code)
    .bind(dept_name)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(())
}

async fn lookup_ipwho(ip: &str) -> Option<IpWho> {
    let url = format!(
        "https://ipwho.is/{}?fields=success,country,country_code,region,city,latitude,longitude",
        ip
    );
    let parsed = HTTP.get(&url).send().await.ok()?.json::<IpWho>().await.ok()?;
    if parsed.success && parsed.country_code.is_some() {
        Some(parsed)
    } else {
        None
    }
}

/// Reverse géocodage officiel : commune la plus proche du point → code et
/// nom du département (couvre métropole + outre-mer).
async fn lookup_departement(lat: f64, lon: f64) -> (Option<String>, Option<String>) {
    let Some(commune) = lookup_commune(lat, lon).await else {
        return (None, None);
    };
    let code = commune
        .code_departement
        .or_else(|| commune.departement.as_ref().and_then(|d| d.code.clone()));
    let name = commune
        .departement
        .and_then(|d| d.nom)
        .or(commune.nom);
    (code, name)
}

/// Commune française la plus proche du point (None hors de France ou en
/// cas d'erreur du service).
async fn lookup_commune(lat: f64, lon: f64) -> Option<GouvCommune> {
    let url = format!(
        "https://geo.api.gouv.fr/communes?lat={}&lon={}&fields=nom,codeDepartement,departement&format=json&geometry=centre",
        lat, lon
    );
    let rows = match HTTP.get(&url).send().await {
        Ok(r) => r.json::<Vec<GouvCommune>>().await.unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    rows.into_iter().next()
}

// ---- Position navigateur partagée par l'utilisateur (opt-in) ----

/// Réponse du reverse géocodage Nominatim (OpenStreetMap) — ville, région
/// et pays d'une position GPS. Usage modéré (comptes opt-in uniquement) ;
/// le client HTTP envoie déjà un User-Agent identifié comme l'exige la
/// politique du service.
#[derive(Debug, serde::Deserialize)]
struct NominatimReverse {
    address: Option<NominatimAddress>,
}

#[derive(Debug, serde::Deserialize)]
struct NominatimAddress {
    city: Option<String>,
    town: Option<String>,
    village: Option<String>,
    municipality: Option<String>,
    city_district: Option<String>,
    state: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
}

/// Ce que l'endpoint rend au navigateur pour confirmer l'enregistrement.
#[derive(Debug, serde::Serialize)]
pub struct PrecisePlace {
    pub ok: bool,
    pub city: Option<String>,
    pub country: Option<String>,
}

/// Enregistre la position exacte partagée par un compte connecté : elle
/// est reverse-géocodée puis stockée dans `ip_geo_cache` sous le hash de
/// l'IP courante avec `source = 'gps'`. Toutes les stats (sessions, pages
/// vues, présence) de cette IP voient alors la bonne ville — y compris
/// l'historique, puisque le join sur ip_hash est vivant. La résolution IP
/// automatique n'écrasera plus cette ligne.
/// Latitude/longitude arrondies à ~1 km : assez pour la carte, pas assez
/// pour une adresse précise — la position brute n'est jamais conservée.
pub async fn set_precise(
    pool: &Pool<Postgres>,
    ip_hash: &str,
    lat: f64,
    lon: f64,
) -> Result<PrecisePlace, String> {
    let rlat = (lat * 100.0).round() / 100.0;
    let rlon = (lon * 100.0).round() / 100.0;

    let url = format!(
        "https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={}&lon={}&zoom=10&accept-language=fr",
        rlat, rlon
    );
    let rev = match HTTP.get(&url).send().await {
        Ok(r) => r.json::<NominatimReverse>().await.ok(),
        Err(_) => None,
    };
    let addr = rev.as_ref().and_then(|r| r.address.as_ref());
    let country_code = addr
        .and_then(|a| a.country_code.clone())
        .map(|c| c.to_uppercase());
    let mut country_name = addr.and_then(|a| a.country.clone());
    let region_name = addr.and_then(|a| a.state.clone());
    let mut city = addr.and_then(|a| {
        a.city
            .clone()
            .or_else(|| a.town.clone())
            .or_else(|| a.village.clone())
            .or_else(|| a.municipality.clone())
            .or_else(|| a.city_district.clone())
    });

    // France : département via geo.api.gouv.fr. Tenté aussi quand
    // Nominatim n'a rien rendu — la commune sert alors de secours pour
    // la ville et le pays.
    let mut dept_code = None;
    let mut dept_name = None;
    if country_code.as_deref().map_or(true, |c| c == "FR") {
        if let Some(commune) = lookup_commune(rlat, rlon).await {
            dept_code = commune
                .code_departement
                .clone()
                .or_else(|| commune.departement.as_ref().and_then(|d| d.code.clone()));
            dept_name = commune
                .departement
                .as_ref()
                .and_then(|d| d.nom.clone())
                .or_else(|| commune.nom.clone());
            if country_code.is_none() {
                country_name = Some("France".to_string());
                city = city.or(commune.nom);
            }
        }
    }
    let country_code = if country_code.is_none() && dept_code.is_some() {
        Some("FR".to_string())
    } else {
        country_code
    };

    sqlx::query(
        r#"INSERT INTO ip_geo_cache
           (ip_hash, country_code, country_name, region_name, city,
            latitude, longitude, dept_code, dept_name, resolved_at, source)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,CURRENT_TIMESTAMP,'gps')
           ON CONFLICT (ip_hash) DO UPDATE SET
             country_code = EXCLUDED.country_code,
             country_name = EXCLUDED.country_name,
             region_name = EXCLUDED.region_name,
             city = EXCLUDED.city,
             latitude = EXCLUDED.latitude,
             longitude = EXCLUDED.longitude,
             dept_code = EXCLUDED.dept_code,
             dept_name = EXCLUDED.dept_name,
             resolved_at = CURRENT_TIMESTAMP,
             source = 'gps'
           WHERE NOT ip_geo_cache.is_proxy"#,
    )
    .bind(ip_hash)
    .bind(country_code)
    .bind(&country_name)
    .bind(region_name)
    .bind(&city)
    .bind(rlat)
    .bind(rlon)
    .bind(dept_code)
    .bind(dept_name)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;

    Ok(PrecisePlace {
        ok: true,
        city,
        country: country_name,
    })
}
