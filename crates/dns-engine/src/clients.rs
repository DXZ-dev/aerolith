//! Per-client counters and service detection from DNS lookups.
//!
//! Privacy: only counters are kept (queries, blocked, and how often each known service was
//! looked up). No list of visited domains is stored, nothing is written to disk, and everything
//! resets when the service restarts.
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Gaming,
    Streaming,
    Downloads,
    Social,
    Video,
}

/// Domain suffix → (service, category). A lookup of any name under the suffix counts as activity
/// for that service. Detection says a device *looked up* a service, which strongly suggests it is
/// being used; it cannot see how much traffic follows.
pub const SERVICES: &[(&str, &str, Category)] = &[
    // Gaming
    ("steampowered.com", "Steam", Category::Gaming),
    ("steamcommunity.com", "Steam", Category::Gaming),
    ("steamserver.net", "Steam", Category::Gaming),
    ("epicgames.com", "Epic Games", Category::Gaming),
    ("epicgames.dev", "Epic Games", Category::Gaming),
    ("riotgames.com", "Riot Games", Category::Gaming),
    ("leagueoflegends.com", "Riot Games", Category::Gaming),
    ("xboxlive.com", "Xbox network", Category::Gaming),
    ("xbox.com", "Xbox network", Category::Gaming),
    ("playstation.net", "PlayStation Network", Category::Gaming),
    ("playstation.com", "PlayStation Network", Category::Gaming),
    ("nintendo.net", "Nintendo", Category::Gaming),
    ("battle.net", "Battle.net", Category::Gaming),
    ("blizzard.com", "Battle.net", Category::Gaming),
    ("ea.com", "EA", Category::Gaming),
    ("roblox.com", "Roblox", Category::Gaming),
    ("rbxcdn.com", "Roblox", Category::Gaming),
    ("minecraft.net", "Minecraft", Category::Gaming),
    ("mojang.com", "Minecraft", Category::Gaming),
    ("fortnite.com", "Fortnite", Category::Gaming),
    ("callofduty.com", "Call of Duty", Category::Gaming),
    ("activision.com", "Call of Duty", Category::Gaming),
    ("ubisoft.com", "Ubisoft", Category::Gaming),
    ("discord.gg", "Discord", Category::Gaming),
    ("discord.com", "Discord", Category::Gaming),
    ("discordapp.com", "Discord", Category::Gaming),
    // Streaming
    ("netflix.com", "Netflix", Category::Streaming),
    ("nflxvideo.net", "Netflix", Category::Streaming),
    ("nflxso.net", "Netflix", Category::Streaming),
    ("disneyplus.com", "Disney+", Category::Streaming),
    ("dssott.com", "Disney+", Category::Streaming),
    ("primevideo.com", "Prime Video", Category::Streaming),
    ("aiv-cdn.net", "Prime Video", Category::Streaming),
    ("hbomax.com", "Max", Category::Streaming),
    ("max.com", "Max", Category::Streaming),
    ("spotify.com", "Spotify", Category::Streaming),
    ("scdn.co", "Spotify", Category::Streaming),
    ("twitch.tv", "Twitch", Category::Streaming),
    ("ttvnw.net", "Twitch", Category::Streaming),
    ("jtvnw.net", "Twitch", Category::Streaming),
    ("crunchyroll.com", "Crunchyroll", Category::Streaming),
    ("tv.apple.com", "Apple TV+", Category::Streaming),
    ("hulu.com", "Hulu", Category::Streaming),
    ("paramountplus.com", "Paramount+", Category::Streaming),
    ("deezer.com", "Deezer", Category::Streaming),
    // Video platforms
    ("youtube.com", "YouTube", Category::Video),
    ("googlevideo.com", "YouTube", Category::Video),
    ("ytimg.com", "YouTube", Category::Video),
    ("tiktok.com", "TikTok", Category::Video),
    ("tiktokcdn.com", "TikTok", Category::Video),
    ("tiktokv.com", "TikTok", Category::Video),
    // Social
    ("facebook.com", "Facebook", Category::Social),
    ("fbcdn.net", "Facebook", Category::Social),
    ("instagram.com", "Instagram", Category::Social),
    ("cdninstagram.com", "Instagram", Category::Social),
    ("whatsapp.net", "WhatsApp", Category::Social),
    ("whatsapp.com", "WhatsApp", Category::Social),
    ("x.com", "X", Category::Social),
    ("twitter.com", "X", Category::Social),
    ("snapchat.com", "Snapchat", Category::Social),
    ("reddit.com", "Reddit", Category::Social),
    // Large downloads and updates
    ("windowsupdate.com", "Windows Update", Category::Downloads),
    ("delivery.mp.microsoft.com", "Windows Update", Category::Downloads),
    ("update.microsoft.com", "Windows Update", Category::Downloads),
    ("swcdn.apple.com", "Apple software update", Category::Downloads),
    ("mesu.apple.com", "Apple software update", Category::Downloads),
    ("steamcontent.com", "Steam downloads", Category::Downloads),
    ("download.epicgames.com", "Epic Games downloads", Category::Downloads),
    ("epicgames-download1.akamaized.net", "Epic Games downloads", Category::Downloads),
    ("dl.playstation.net", "PlayStation downloads", Category::Downloads),
    ("assets1.xboxlive.com", "Xbox downloads", Category::Downloads),
    ("play.googleapis.com", "Google Play downloads", Category::Downloads),
    ("archive.ubuntu.com", "Ubuntu updates", Category::Downloads),
    ("security.ubuntu.com", "Ubuntu updates", Category::Downloads),
    ("deb.debian.org", "Debian updates", Category::Downloads),
];

fn index() -> &'static HashMap<&'static str, (&'static str, Category)> {
    static I: OnceLock<HashMap<&'static str, (&'static str, Category)>> = OnceLock::new();
    I.get_or_init(|| SERVICES.iter().map(|(s, n, c)| (*s, (*n, *c))).collect())
}

/// The most specific known suffix of `name` (lower-case, no trailing dot).
pub fn detect(name: &str) -> Option<(&'static str, Category)> {
    let idx = index();
    let mut rest = name;
    loop {
        if let Some(v) = idx.get(rest) {
            return Some(*v);
        }
        match rest.split_once('.') {
            Some((_, r)) => rest = r,
            None => return None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServiceUse {
    pub category: Option<Category>,
    pub lookups: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ClientStats {
    pub queries: u64,
    pub blocked: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub services: HashMap<&'static str, ServiceUse>,
}

/// Bounded so a flood of spoofed source addresses cannot grow memory without limit.
const MAX_CLIENTS: usize = 4096;

#[derive(Default)]
pub struct Clients {
    map: Mutex<HashMap<IpAddr, ClientStats>>,
}

impl Clients {
    pub fn record(&self, ip: IpAddr, name: &str, blocked: bool, now_unix: i64) {
        let service = detect(name);
        let mut m = self.map.lock();
        if !m.contains_key(&ip) && m.len() >= MAX_CLIENTS {
            // Drop the client seen longest ago.
            if let Some(old) = m.iter().min_by_key(|(_, c)| c.last_seen_unix).map(|(k, _)| *k) {
                m.remove(&old);
            }
        }
        let c = m.entry(ip).or_insert_with(|| ClientStats {
            first_seen_unix: now_unix,
            ..Default::default()
        });
        c.queries += 1;
        c.blocked += blocked as u64;
        c.last_seen_unix = now_unix;
        if let (Some((svc, cat)), false) = (service, blocked) {
            let u = c.services.entry(svc).or_insert_with(|| ServiceUse {
                category: Some(cat),
                first_seen_unix: now_unix,
                ..Default::default()
            });
            u.lookups += 1;
            u.last_seen_unix = now_unix;
        }
    }

    pub fn snapshot(&self) -> HashMap<IpAddr, ClientStats> {
        self.map.lock().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_most_specific_suffix() {
        assert_eq!(detect("rr3---sn-abc.googlevideo.com").unwrap().0, "YouTube");
        assert_eq!(detect("api.steampowered.com").unwrap().1, Category::Gaming);
        assert_eq!(detect("download.epicgames.com").unwrap().1, Category::Downloads);
        assert_eq!(detect("www.epicgames.com").unwrap().1, Category::Gaming);
        assert!(detect("example.com").is_none());
        assert!(detect("notnetflix.com").is_none(), "suffix match is label-aligned");
    }

    #[test]
    fn records_counts_without_domains() {
        let c = Clients::default();
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        c.record(ip, "www.netflix.com", false, 10);
        c.record(ip, "ads.example", true, 11);
        c.record(ip, "example.org", false, 12);
        let s = &c.snapshot()[&ip];
        assert_eq!((s.queries, s.blocked), (3, 1));
        assert_eq!(s.services["Netflix"].lookups, 1);
        assert_eq!(s.services.len(), 1, "unknown domains are not stored");
    }
}
