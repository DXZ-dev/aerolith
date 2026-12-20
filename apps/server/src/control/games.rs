//! Online game connection quality: DNS time, ping (TCP connect time), jitter and loss towards the
//! public service endpoints of popular games, measured from this server's internet connection.
//!
//! What this is and is not: it measures the path to each publisher's login/API endpoints, which
//! sit with the game services and are the same network route most players' traffic follows. It is
//! not the match server (those change per match and rarely answer probes), and it does not include
//! a device's own Wi-Fi. Results are measurements, never estimates.
use super::{bad, ApiError, Control, Ctl};
use aerolith_core::journal::now_unix;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub struct Game {
    pub id: &'static str,
    pub name: &'static str,
    /// Names of the services AEROLITH recognises in DNS lookups (see `dns_engine::clients`).
    pub services: &'static [&'static str],
    /// (what it is, host name); probed on port 443.
    pub endpoints: &'static [(&'static str, &'static str)],
}

pub const GAMES: &[Game] = &[
    Game {
        id: "fortnite",
        name: "Fortnite and Epic Games",
        services: &["Fortnite", "Epic Games"],
        endpoints: &[("Epic Games site", "www.epicgames.com"), ("Fortnite", "fortnite.com")],
    },
    Game {
        id: "steam",
        name: "Steam (Counter-Strike 2, Dota 2, …)",
        services: &["Steam"],
        endpoints: &[("Steam API", "api.steampowered.com"), ("Steam community", "steamcommunity.com")],
    },
    Game {
        id: "valorant",
        name: "Valorant",
        services: &["Riot Games"],
        endpoints: &[("Valorant", "www.valorant.com"), ("Riot login", "auth.riotgames.com")],
    },
    Game {
        id: "lol",
        name: "League of Legends",
        services: &["Riot Games"],
        endpoints: &[
            ("League of Legends", "www.leagueoflegends.com"),
            ("Riot login", "auth.riotgames.com"),
        ],
    },
    Game {
        id: "minecraft",
        name: "Minecraft",
        services: &["Minecraft"],
        endpoints: &[
            ("Session server", "sessionserver.mojang.com"),
            ("Minecraft services", "api.minecraftservices.com"),
        ],
    },
    Game {
        id: "roblox",
        name: "Roblox",
        services: &["Roblox"],
        endpoints: &[("Roblox", "www.roblox.com"), ("Game join", "gamejoin.roblox.com")],
    },
    Game {
        id: "xbox",
        name: "Xbox network",
        services: &["Xbox network"],
        endpoints: &[
            ("Xbox Live login", "xsts.auth.xboxlive.com"),
            ("Microsoft account", "login.live.com"),
        ],
    },
    Game {
        id: "psn",
        name: "PlayStation Network",
        services: &["PlayStation Network"],
        endpoints: &[
            ("PSN login", "auth.api.sonyentertainmentnetwork.com"),
            ("PlayStation", "www.playstation.com"),
        ],
    },
    Game {
        id: "nintendo",
        name: "Nintendo Switch online",
        services: &["Nintendo"],
        endpoints: &[("Nintendo account", "accounts.nintendo.com")],
    },
    Game {
        id: "discord",
        name: "Discord (voice and chat)",
        services: &["Discord"],
        endpoints: &[("Gateway", "gateway.discord.gg"), ("Discord", "discord.com")],
    },
    Game {
        id: "cod",
        name: "Call of Duty and Warzone",
        services: &["Call of Duty"],
        endpoints: &[("Call of Duty", "www.callofduty.com"), ("Activision", "www.activision.com")],
    },
    Game {
        id: "battlenet",
        name: "Battle.net (Overwatch, WoW, Diablo)",
        services: &["Battle.net"],
        endpoints: &[
            ("Battle.net", "us.battle.net"),
            ("Overwatch", "overwatch.blizzard.com"),
            ("World of Warcraft", "worldofwarcraft.blizzard.com"),
        ],
    },
    Game {
        id: "ea",
        name: "EA (EA FC, Apex Legends)",
        services: &["EA"],
        endpoints: &[("EA account", "accounts.ea.com"), ("Apex Legends", "apexlegends.com")],
    },
    Game {
        id: "ubisoft",
        name: "Ubisoft (Rainbow Six, The Division)",
        services: &["Ubisoft"],
        endpoints: &[("Ubisoft services", "public-ubiservices.ubi.com")],
    },
    Game {
        id: "rockstar",
        name: "Rockstar (GTA Online)",
        services: &[],
        endpoints: &[
            ("Social Club", "socialclub.rockstargames.com"),
            ("Rockstar", "www.rockstargames.com"),
        ],
    },
    Game {
        id: "rocketleague",
        name: "Rocket League",
        services: &["Epic Games"],
        endpoints: &[("Rocket League", "rocketleague.com")],
    },
    Game {
        id: "pubg",
        name: "PUBG",
        services: &[],
        endpoints: &[("PUBG", "pubg.com")],
    },
    Game {
        id: "mlbb",
        name: "Mobile Legends",
        services: &[],
        endpoints: &[("Mobile Legends", "mobilelegends.com")],
    },
    Game {
        id: "supercell",
        name: "Supercell (Clash Royale, Brawl Stars)",
        services: &[],
        endpoints: &[("Supercell", "www.supercell.com")],
    },
    Game {
        id: "genshin",
        name: "Genshin Impact (HoYoverse)",
        services: &[],
        endpoints: &[("HoYoverse", "hoyoverse.com")],
    },
    Game {
        id: "freefire",
        name: "Free Fire (Garena)",
        services: &[],
        endpoints: &[("Garena", "garena.com")],
    },
    Game {
        id: "pokemongo",
        name: "Pokémon GO",
        services: &[],
        endpoints: &[("Niantic", "www.nianticlabs.com"), ("Pokémon GO", "pokemongolive.com")],
    },
    Game {
        id: "amongus",
        name: "Among Us",
        services: &[],
        endpoints: &[("Innersloth", "www.innersloth.com")],
    },
    Game {
        id: "hytale",
        name: "Hytale",
        services: &[],
        endpoints: &[("Hytale", "hytale.com")],
    },
];

const SAMPLES: usize = 8;
const TIMEOUT: Duration = Duration::from_millis(2000);

#[derive(Clone, Serialize)]
pub struct EndpointResult {
    pub label: String,
    pub host: String,
    pub ip: Option<String>,
    pub dns_ms: Option<f64>,
    pub sent: usize,
    pub lost: usize,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub median_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

#[derive(Clone, Serialize)]
pub struct GameResult {
    pub ran_unix: i64,
    pub endpoints: Vec<EndpointResult>,
    pub avg_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_percent: f64,
    pub grade: &'static str,
}

#[derive(Clone, Serialize)]
struct Point {
    ts: i64,
    avg_ms: Option<f64>,
    jitter_ms: Option<f64>,
    loss_percent: f64,
}

#[derive(Default)]
struct GameState {
    last: parking_lot::Mutex<HashMap<&'static str, GameResult>>,
    history: parking_lot::Mutex<HashMap<&'static str, VecDeque<Point>>>,
    running: AtomicBool,
}

fn state() -> &'static GameState {
    static S: OnceLock<GameState> = OnceLock::new();
    S.get_or_init(GameState::default)
}

/// Statistics of the successful samples (milliseconds). Jitter is the mean change between
/// consecutive samples, as in RFC 3550.
/// (min, average, median, max, jitter)
type Stats = (Option<f64>, Option<f64>, Option<f64>, Option<f64>, Option<f64>);

pub fn stats(samples: &[f64]) -> Stats {
    if samples.is_empty() {
        return (None, None, None, None, None);
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let avg = samples.iter().sum::<f64>() / samples.len() as f64;
    let median = if s.len() % 2 == 1 {
        s[s.len() / 2]
    } else {
        (s[s.len() / 2 - 1] + s[s.len() / 2]) / 2.0
    };
    let jitter = if samples.len() > 1 {
        samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (samples.len() - 1) as f64
    } else {
        0.0
    };
    (Some(s[0]), Some(avg), Some(median), Some(s[s.len() - 1]), Some(jitter))
}

/// Plain-language grade from what online games need: low and steady delay, no lost packets.
pub fn grade(avg: Option<f64>, jitter: Option<f64>, loss: f64) -> &'static str {
    let (Some(a), Some(j)) = (avg, jitter) else { return "Unreachable" };
    if loss >= 5.0 || a >= 150.0 || j >= 40.0 {
        "Poor"
    } else if loss >= 2.0 || a >= 80.0 || j >= 20.0 {
        "Fair"
    } else if a >= 40.0 || j >= 10.0 || loss > 0.0 {
        "Good"
    } else {
        "Excellent"
    }
}

fn r1(x: Option<f64>) -> Option<f64> {
    x.map(|v| (v * 10.0).round() / 10.0)
}

async fn probe(ctl: &Control, label: &str, host: &str) -> EndpointResult {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    let mut res = EndpointResult {
        label: label.into(),
        host: host.into(),
        ip: None,
        dns_ms: None,
        sent: SAMPLES,
        lost: SAMPLES,
        min_ms: None,
        avg_ms: None,
        median_ms: None,
        max_ms: None,
        jitter_ms: None,
    };
    // DNS through AEROLITH's own resolver: this is the lookup time your devices get.
    let Ok(name) = Name::from_ascii(format!("{host}.")) else {
        return res;
    };
    let mut q = Message::new();
    q.set_id(rand::random())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::A));
    let t = Instant::now();
    let (resp, _) = ctl.resolver.handle(&q).await;
    let dns = t.elapsed().as_secs_f64() * 1000.0;
    let Some(ip) = resp.answers().iter().find_map(|a| match a.data() {
        RData::A(v) if !v.0.is_unspecified() => Some(IpAddr::V4(v.0)),
        _ => None,
    }) else {
        return res;
    };
    res.dns_ms = r1(Some(dns));
    res.ip = Some(ip.to_string());
    let addr = SocketAddr::new(ip, 443);
    let mut ok = vec![];
    for i in 0..SAMPLES {
        let t = Instant::now();
        if let Ok(Ok(s)) = tokio::time::timeout(TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            ok.push(t.elapsed().as_secs_f64() * 1000.0);
            drop(s);
        }
        if i + 1 < SAMPLES {
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }
    res.lost = SAMPLES - ok.len();
    let (min, avg, med, max, jit) = stats(&ok);
    (res.min_ms, res.avg_ms, res.median_ms, res.max_ms, res.jitter_ms) = (r1(min), r1(avg), r1(med), r1(max), r1(jit));
    res
}

async fn test_game(ctl: &Control, g: &'static Game) -> GameResult {
    let mut eps = vec![];
    for (label, host) in g.endpoints {
        eps.push(probe(ctl, label, host).await);
    }
    let answered: Vec<&EndpointResult> = eps.iter().filter(|e| e.avg_ms.is_some()).collect();
    let avg = (!answered.is_empty()).then(|| answered.iter().filter_map(|e| e.avg_ms).sum::<f64>() / answered.len() as f64);
    let jitter = answered
        .iter()
        .filter_map(|e| e.jitter_ms)
        .fold(None, |m: Option<f64>, v| Some(m.map_or(v, |x| x.max(v))));
    let (sent, lost) = eps.iter().fold((0, 0), |(s, l), e| (s + e.sent, l + e.lost));
    let loss = if sent == 0 {
        0.0
    } else {
        (lost as f64 / sent as f64 * 1000.0).round() / 10.0
    };
    GameResult {
        ran_unix: now_unix(),
        grade: grade(avg, jitter, loss),
        avg_ms: r1(avg),
        jitter_ms: r1(jitter),
        loss_percent: loss,
        endpoints: eps,
    }
}

impl Control {
    /// Services recognised on any device within `secs`.
    fn active_services(&self, secs: i64) -> Vec<&'static str> {
        let now = now_unix();
        let mut v: Vec<&'static str> = self
            .resolver
            .clients()
            .snapshot()
            .values()
            .flat_map(|c| c.services.iter().filter(|(_, u)| now - u.last_seen_unix < secs).map(|(n, _)| *n))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    async fn run_games(&self, ids: Vec<&'static Game>) {
        let s = state();
        if s.running.swap(true, Ordering::SeqCst) {
            return;
        }
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(6));
        let futs = ids.into_iter().map(|g| {
            let sem = sem.clone();
            async move {
                let _p = sem.acquire().await;
                (g, test_game(self, g).await)
            }
        });
        let results = futures_collect(futs).await;
        for (g, r) in results {
            let mut h = s.history.lock();
            let q = h.entry(g.id).or_default();
            if q.len() >= 144 {
                q.pop_front();
            }
            q.push_back(Point {
                ts: r.ran_unix,
                avg_ms: r.avg_ms,
                jitter_ms: r.jitter_ms,
                loss_percent: r.loss_percent,
            });
            drop(h);
            s.last.lock().insert(g.id, r);
        }
        s.running.store(false, Ordering::SeqCst);
    }

    fn games_view(&self) -> serde_json::Value {
        let s = state();
        let active = self.active_services(1800);
        let last = s.last.lock();
        let hist = s.history.lock();
        let games: Vec<_> = GAMES
            .iter()
            .map(|g| {
                json!({
                    "id": g.id, "name": g.name,
                    "active": g.services.iter().any(|x| active.contains(x)),
                    "detected_by_dns": !g.services.is_empty(),
                    "last": last.get(g.id),
                    "history": hist.get(g.id).map(|q| q.iter().collect::<Vec<_>>()),
                })
            })
            .collect();
        json!({
            "games": games,
            "running": s.running.load(Ordering::SeqCst),
            "limits": "Measured from this server's internet connection to each publisher's service endpoints (TCP connect time, 8 samples). Match servers change per match and a device's own Wi-Fi is not included, so use this to compare games and to see when your connection gets worse, not as an exact in-match ping."
        })
    }
}

/// Polls futures concurrently without an extra dependency: spawn-free, in the same task.
async fn futures_collect<I, F, T>(it: I) -> Vec<T>
where
    I: IntoIterator<Item = F>,
    F: std::future::Future<Output = T>,
{
    use std::pin::Pin;
    let mut futs: Vec<Pin<Box<F>>> = it.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<T>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut pending = false;
        for (i, f) in futs.iter_mut().enumerate() {
            if out[i].is_none() {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => out[i] = Some(v),
                    std::task::Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(())
        }
    })
    .await;
    out.into_iter().flatten().collect()
}

#[derive(Deserialize)]
struct TestBody {
    ids: Option<Vec<String>>,
}

/// (name, grade, average ping) of the games tested so far.
pub(super) fn tested() -> Vec<(&'static str, &'static str, Option<f64>)> {
    let last = state().last.lock();
    GAMES
        .iter()
        .filter_map(|g| last.get(g.id).map(|r| (g.name, r.grade, r.avg_ms)))
        .collect()
}

pub(super) fn spawn(ctl: Ctl) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            // every 5 minutes: the games that devices on this network have used in the last half hour
            let active = ctl.active_services(1800);
            let ids: Vec<&'static Game> = GAMES.iter().filter(|g| g.services.iter().any(|s| active.contains(s))).collect();
            if !ids.is_empty() {
                ctl.run_games(ids).await;
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    })
}

pub(super) fn routes() -> Router<Ctl> {
    Router::new()
        .route("/api/v1/games", get(|State(c): State<Ctl>| async move { Json(c.games_view()) }))
        .route(
            "/api/v1/games/test",
            axum::routing::post(|State(c): State<Ctl>, Json(b): Json<TestBody>| async move {
                if state().running.load(Ordering::SeqCst) {
                    return Err(ApiError(axum::http::StatusCode::CONFLICT, "a test is already running".into()));
                }
                let games: Vec<&'static Game> = match b.ids {
                    Some(ids) if !ids.is_empty() => {
                        let g: Vec<_> = GAMES.iter().filter(|g| ids.iter().any(|i| i == g.id)).collect();
                        if g.is_empty() {
                            return Err(bad("unknown game"));
                        }
                        g
                    }
                    _ => GAMES.iter().collect(),
                };
                let c2 = c.clone();
                tokio::spawn(async move { c2.run_games(games).await });
                Ok(Json(json!({ "started": true })))
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_and_jitter() {
        let (min, avg, med, max, jit) = stats(&[10.0, 12.0, 11.0, 30.0]);
        assert_eq!((min, max), (Some(10.0), Some(30.0)));
        assert!((avg.unwrap() - 15.75).abs() < 1e-9);
        assert_eq!(med, Some(11.5));
        assert!((jit.unwrap() - (2.0 + 1.0 + 19.0) / 3.0).abs() < 1e-9);
        assert_eq!(stats(&[]), (None, None, None, None, None));
    }

    #[test]
    fn grades_follow_delay_jitter_and_loss() {
        assert_eq!(grade(Some(20.0), Some(3.0), 0.0), "Excellent");
        assert_eq!(grade(Some(45.0), Some(3.0), 0.0), "Good");
        assert_eq!(grade(Some(20.0), Some(3.0), 1.0), "Good");
        assert_eq!(grade(Some(90.0), Some(5.0), 0.0), "Fair");
        assert_eq!(grade(Some(20.0), Some(50.0), 0.0), "Poor");
        assert_eq!(grade(Some(20.0), Some(3.0), 6.0), "Poor");
        assert_eq!(grade(None, None, 100.0), "Unreachable");
    }

    #[test]
    fn the_catalog_is_consistent() {
        let mut ids: Vec<_> = GAMES.iter().map(|g| g.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), GAMES.len(), "ids are unique");
        assert!(GAMES
            .iter()
            .all(|g| !g.endpoints.is_empty() && g.endpoints.iter().all(|(_, h)| h.contains('.') && !h.contains('/'))));
        // every service name a game claims is one the DNS detection knows
        let known: std::collections::HashSet<&str> = dns_engine::clients::SERVICES.iter().map(|s| s.1).collect();
        for g in GAMES {
            for s in g.services {
                assert!(known.contains(s), "{} lists unknown service {s}", g.id);
            }
        }
    }
}
