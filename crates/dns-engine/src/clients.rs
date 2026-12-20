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

impl Category {
    pub const ALL: [Category; 5] = [
        Category::Gaming,
        Category::Streaming,
        Category::Downloads,
        Category::Social,
        Category::Video,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Gaming => "gaming",
            Category::Streaming => "streaming",
            Category::Downloads => "downloads",
            Category::Social => "social",
            Category::Video => "video",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.as_str() == s)
    }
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
    ("telegram.org", "Telegram", Category::Social),
    ("t.me", "Telegram", Category::Social),
    ("telegram.me", "Telegram", Category::Social),
    ("cdn-telegram.org", "Telegram", Category::Social),
    ("telesco.pe", "Telegram", Category::Social),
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

/// Cloud services that smart-home devices talk to: (domain, kind of device, brand). A device that looks
/// one up is very probably that kind of device (or runs that brand's app), which is how it gets a type.
const SMART: &[(&str, &str, &str)] = &[
    ("hik-connect.com", "camera", "Hikvision"),
    ("ezvizlife.com", "camera", "EZVIZ"),
    ("reolink.com", "camera", "Reolink"),
    ("wyzecam.com", "camera", "Wyze"),
    ("wyze.com", "camera", "Wyze"),
    ("arlo.com", "camera", "Arlo"),
    ("blinkforhome.com", "camera", "Blink"),
    ("eufylife.com", "camera", "Eufy"),
    ("easy4ip.com", "camera", "Dahua"),
    ("imoulife.com", "camera", "Imou"),
    ("tuyaeu.com", "smart plug or bulb", "Tuya"),
    ("tuyaus.com", "smart plug or bulb", "Tuya"),
    ("tuyacn.com", "smart plug or bulb", "Tuya"),
    ("tplinkcloud.com", "smart plug or bulb", "TP-Link"),
    ("meross.com", "smart plug or bulb", "Meross"),
    ("meethue.com", "smart plug or bulb", "Philips Hue"),
    ("lifx.com", "smart plug or bulb", "LIFX"),
    ("shelly.cloud", "smart plug or bulb", "Shelly"),
    ("coolkit.cc", "smart plug or bulb", "Sonoff"),
    ("ewelink.cc", "smart plug or bulb", "Sonoff"),
    ("govee.com", "smart plug or bulb", "Govee"),
    ("sonos.com", "smart speaker", "Sonos"),
    ("lgtvsdp.com", "smart TV", "LG"),
    ("lgsmartad.com", "smart TV", "LG"),
    ("samsungcloudsolution.com", "smart TV", "Samsung"),
    ("roku.com", "smart TV", "Roku"),
    ("vizio.com", "smart TV", "Vizio"),
    ("roborock.com", "robot vacuum", "Roborock"),
    ("ecovacs.com", "robot vacuum", "Ecovacs"),
    ("irobot.com", "robot vacuum", "iRobot"),
];

/// The kind of smart-home device and the brand a name belongs to, if it is one of the cloud services above.
pub fn detect_smart(name: &str) -> Option<(&'static str, &'static str)> {
    let mut rest = name;
    loop {
        if let Some((_, k, b)) = SMART.iter().find(|(h, _, _)| *h == rest) {
            return Some((k, b));
        }
        rest = rest.split_once('.')?.1;
    }
}

/// Public secure-DNS providers (DNS over HTTPS/TLS host names). A device that looks one up is very
/// probably using that resolver instead of this server, so its lookups may skip the filtering.
const SECURE_DNS: &[(&str, &str)] = &[
    ("dns.google", "Google"),
    ("dns.google.com", "Google"),
    ("cloudflare-dns.com", "Cloudflare"),
    ("one.one.one.one", "Cloudflare"),
    ("dns.quad9.net", "Quad9"),
    ("dns.nextdns.io", "NextDNS"),
    ("doh.opendns.com", "OpenDNS"),
    ("dns.opendns.com", "OpenDNS"),
    ("dns.mullvad.net", "Mullvad"),
    ("doh.cleanbrowsing.org", "CleanBrowsing"),
    ("doh.dns.sb", "DNS.SB"),
    ("dns.sb", "DNS.SB"),
    ("use-application-dns.net", "Firefox secure-DNS check"),
];

/// The secure-DNS provider `name` belongs to, if it is one.
pub fn detect_secure_dns(name: &str) -> Option<&'static str> {
    let mut rest = name;
    loop {
        if let Some((_, p)) = SECURE_DNS.iter().find(|(h, _)| *h == rest) {
            return Some(p);
        }
        match rest.split_once('.') {
            Some((_, r)) => rest = r,
            None => return None,
        }
    }
}

/// Whether the main label of `name` looks machine-generated (long, high entropy, few vowels or many
/// digits), like the names some malware tries in bulk. Only meaningful for names that do not exist.
pub fn looks_generated(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let l = labels[labels.len() - 2];
    let n = l.chars().count();
    if n < 12 || !l.is_ascii() {
        return false;
    }
    let mut counts = [0u32; 256];
    for b in l.bytes() {
        counts[b as usize] += 1;
    }
    let entropy: f64 = counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n as f64;
            -p * p.log2()
        })
        .sum();
    let vowels = l.bytes().filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')).count() as f64 / n as f64;
    let digits = l.bytes().filter(u8::is_ascii_digit).count() as f64 / n as f64;
    entropy >= 3.0 && (vowels < 0.25 || digits > 0.25)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServiceUse {
    pub category: Option<Category>,
    pub lookups: u64,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
}

/// Minutes of per-category history kept for each device (a ring of one-minute buckets).
pub const RING_MINUTES: usize = 16;

/// One minute of lookups: per category (in `Category::ALL` order) plus every lookup.
#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    minute: i64,
    cat: [u32; 5],
    all: u32,
}

/// What a device did lately, from the lookups of the last few minutes.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Activity {
    /// Lookups of known services per category in the window.
    pub by_category: [u32; 5],
    /// Every lookup in the window, known service or not.
    pub lookups: u32,
}

impl Activity {
    /// The category with most lookups, if it reaches `min_lookups`. Ties go to the first of
    /// gaming, downloads, streaming, video, social (what is most sensitive to delay first).
    pub fn dominant(&self, min_lookups: u32) -> Option<Category> {
        const ORDER: [Category; 5] = [
            Category::Gaming,
            Category::Downloads,
            Category::Streaming,
            Category::Video,
            Category::Social,
        ];
        let n = |c: Category| self.by_category[Category::ALL.iter().position(|x| *x == c).unwrap_or(0)];
        let best = ORDER.into_iter().map(n).max().unwrap_or(0);
        (best >= min_lookups.max(1))
            .then(|| ORDER.into_iter().find(|c| n(*c) == best))
            .flatten()
    }

    pub fn count(&self, c: Category) -> u32 {
        self.by_category[Category::ALL.iter().position(|x| *x == c).unwrap_or(0)]
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ClientStats {
    pub queries: u64,
    pub blocked: u64,
    /// Answers that said the name does not exist.
    pub nxdomain: u64,
    /// Names this device asked for the first time (counted up to a cap per device).
    pub new_names: u64,
    /// Names that did not exist and look machine-generated.
    pub dga_like: u64,
    /// Secure-DNS providers this device looked up.
    pub own_dns: Vec<&'static str>,
    /// (kind, brand) of smart-home cloud services this device looked up.
    pub smart: Vec<(&'static str, &'static str)>,
    #[serde(skip)]
    seen: std::collections::HashSet<u64>,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub services: HashMap<&'static str, ServiceUse>,
    #[serde(skip)]
    ring: [Bucket; RING_MINUTES],
}

impl ClientStats {
    /// Lookups of the last `window_min` minutes (1 to `RING_MINUTES`) up to `now_unix`.
    pub fn activity(&self, now_unix: i64, window_min: u32) -> Activity {
        let now_min = now_unix.div_euclid(60);
        let w = i64::from(window_min.clamp(1, RING_MINUTES as u32));
        let mut a = Activity::default();
        for b in &self.ring {
            if b.minute > now_min - w && b.minute <= now_min {
                for (i, n) in b.cat.iter().enumerate() {
                    a.by_category[i] += n;
                }
                a.lookups += b.all;
            }
        }
        a
    }

    /// Sums the counters of several addresses of the same device (e.g. its IPv4 and IPv6 ones).
    pub fn merged(parts: &[&ClientStats]) -> ClientStats {
        let mut out = ClientStats::default();
        for (i, p) in parts.iter().enumerate() {
            out.queries += p.queries;
            out.blocked += p.blocked;
            out.nxdomain += p.nxdomain;
            out.new_names += p.new_names;
            out.dga_like += p.dga_like;
            for d in &p.own_dns {
                if !out.own_dns.contains(d) {
                    out.own_dns.push(d);
                }
            }
            for d in &p.smart {
                if !out.smart.contains(d) {
                    out.smart.push(*d);
                }
            }
            out.first_seen_unix = if i == 0 {
                p.first_seen_unix
            } else {
                out.first_seen_unix.min(p.first_seen_unix)
            };
            out.last_seen_unix = out.last_seen_unix.max(p.last_seen_unix);
            for b in p.ring.iter().filter(|b| b.all > 0) {
                let slot = &mut out.ring[b.minute.rem_euclid(RING_MINUTES as i64) as usize];
                if slot.minute != b.minute {
                    if slot.all > 0 && slot.minute > b.minute {
                        continue;
                    }
                    *slot = Bucket {
                        minute: b.minute,
                        ..Default::default()
                    };
                }
                for i in 0..5 {
                    slot.cat[i] += b.cat[i];
                }
                slot.all += b.all;
            }
            for (name, u) in &p.services {
                let e = out.services.entry(*name).or_insert(ServiceUse {
                    category: u.category,
                    lookups: 0,
                    first_seen_unix: u.first_seen_unix,
                    last_seen_unix: u.last_seen_unix,
                });
                e.lookups += u.lookups;
                e.first_seen_unix = e.first_seen_unix.min(u.first_seen_unix);
                e.last_seen_unix = e.last_seen_unix.max(u.last_seen_unix);
            }
        }
        out
    }
}

/// Bounded so a flood of spoofed source addresses cannot grow memory without limit.
const MAX_CLIENTS: usize = 4096;
/// Names remembered per device to tell new ones from repeats.
const MAX_SEEN_NAMES: usize = 20_000;

#[derive(Default)]
pub struct Clients {
    map: Mutex<HashMap<IpAddr, ClientStats>>,
}

impl Clients {
    pub fn record(&self, ip: IpAddr, name: &str, blocked: bool, nxdomain: bool, now_unix: i64) {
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
        c.nxdomain += nxdomain as u64;
        if nxdomain && looks_generated(name) {
            c.dga_like += 1;
        }
        if let Some(p) = detect_secure_dns(name) {
            if !c.own_dns.contains(&p) && c.own_dns.len() < 16 {
                c.own_dns.push(p);
            }
        }
        if let Some(k) = detect_smart(name) {
            if !c.smart.contains(&k) && c.smart.len() < 8 {
                c.smart.push(k);
            }
        }
        c.last_seen_unix = now_unix;
        {
            let minute = now_unix.div_euclid(60);
            let slot = &mut c.ring[minute.rem_euclid(RING_MINUTES as i64) as usize];
            if slot.minute != minute {
                *slot = Bucket {
                    minute,
                    ..Default::default()
                };
            }
            slot.all += 1;
            if let (Some((_, cat)), false) = (service, blocked) {
                if let Some(i) = Category::ALL.iter().position(|x| *x == cat) {
                    slot.cat[i] += 1;
                }
            }
        }
        if c.seen.len() < MAX_SEEN_NAMES {
            use std::hash::{Hash, Hasher};
            let mut hs = std::collections::hash_map::DefaultHasher::new();
            name.hash(&mut hs);
            if c.seen.insert(hs.finish()) {
                c.new_names += 1;
            }
        }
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
    fn merges_addresses_of_one_device() {
        let a = ClientStats {
            queries: 3,
            blocked: 1,
            first_seen_unix: 10,
            last_seen_unix: 20,
            services: HashMap::new(),
            ..Default::default()
        };
        let b = ClientStats {
            queries: 4,
            blocked: 0,
            first_seen_unix: 5,
            last_seen_unix: 30,
            services: HashMap::new(),
            ..Default::default()
        };
        let m = ClientStats::merged(&[&a, &b]);
        assert_eq!((m.queries, m.blocked, m.first_seen_unix, m.last_seen_unix), (7, 1, 5, 30));
    }

    #[test]
    fn activity_covers_only_the_window_and_ignores_blocked_lookups() {
        let c = Clients::default();
        let ip: IpAddr = "192.168.1.30".parse().unwrap();
        let t = 1_000_000 * 60; // a minute boundary
        for i in 0..4 {
            c.record(ip, "api.steampowered.com", false, false, t + i);
        }
        c.record(ip, "store.steampowered.com", true, false, t + 5); // blocked: not activity
        c.record(ip, "example.org", false, false, t + 6);
        let s = &c.snapshot()[&ip];
        let a = s.activity(t + 30, 5);
        assert_eq!((a.count(Category::Gaming), a.lookups), (4, 6));
        assert_eq!(a.dominant(3), Some(Category::Gaming));
        assert_eq!(a.dominant(5), None, "below the minimum it is not an activity");
        // Seven minutes later it is out of a 5-minute window, but still inside 10.
        assert_eq!(s.activity(t + 7 * 60, 5).lookups, 0);
        assert_eq!(s.activity(t + 7 * 60, 10).lookups, 6);
    }

    #[test]
    fn activity_merges_addresses_of_one_device() {
        let c = Clients::default();
        let (a, b): (IpAddr, IpAddr) = ("192.168.1.31".parse().unwrap(), "fd00::31".parse().unwrap());
        let t = 2_000_000 * 60;
        c.record(a, "www.netflix.com", false, false, t);
        c.record(b, "www.netflix.com", false, false, t + 1);
        let snap = c.snapshot();
        let m = ClientStats::merged(&[&snap[&a], &snap[&b]]);
        assert_eq!(m.activity(t + 10, 5).count(Category::Streaming), 2);
    }

    #[test]
    fn spots_generated_names_and_secure_dns() {
        for n in ["xkqjzpwvmtrnbgh.com", "kdj3h2k9s8dh2k3j.net", "q7w8e9r1t2y3u4i5.info"] {
            assert!(looks_generated(n), "{n}");
        }
        for n in [
            "wikipedia.org",
            "internationalbusinessmachines.com",
            "www.google.com",
            "a.b",
            "steamcommunity.com",
            "rr3---sn-abcdefg.googlevideo.com",
        ] {
            assert!(!looks_generated(n), "{n}");
        }
        assert_eq!(detect_secure_dns("mozilla.cloudflare-dns.com"), Some("Cloudflare"));
        assert_eq!(detect_secure_dns("dns.google"), Some("Google"));
        assert_eq!(detect_secure_dns("notdns.google.example"), None);
        assert_eq!(detect_smart("a1.tuyaeu.com"), Some(("smart plug or bulb", "Tuya")));
        assert_eq!(detect_smart("api.hik-connect.com"), Some(("camera", "Hikvision")));
        assert_eq!(detect_smart("notroku.com"), None);
        assert_eq!(detect_smart("roku.com.evil.net"), None);
        let c = Clients::default();
        let ip: IpAddr = "192.168.1.50".parse().unwrap();
        c.record(ip, "dns.google", false, false, 10);
        c.record(ip, "xkqjzpwvmtrnbgh.com", false, true, 11);
        c.record(ip, "xkqjzpwvmtrnbgh.com", false, false, 12); // exists: not counted
        let s = &c.snapshot()[&ip];
        assert_eq!((s.dga_like, s.own_dns.clone()), (1, vec!["Google"]));
    }

    #[test]
    fn detects_most_specific_suffix() {
        assert_eq!(detect("rr3---sn-abc.googlevideo.com").unwrap().0, "YouTube");
        assert_eq!(detect("api.steampowered.com").unwrap().1, Category::Gaming);
        assert_eq!(detect("download.epicgames.com").unwrap().1, Category::Downloads);
        assert_eq!(detect("www.epicgames.com").unwrap().1, Category::Gaming);
        assert!(detect("example.com").is_none());
        assert_eq!(detect("web.telegram.org").unwrap().0, "Telegram");
        assert!(detect("notnetflix.com").is_none(), "suffix match is label-aligned");
    }

    #[test]
    fn records_counts_without_domains() {
        let c = Clients::default();
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        c.record(ip, "www.netflix.com", false, false, 10);
        c.record(ip, "ads.example", true, false, 11);
        c.record(ip, "example.org", false, false, 12);
        let s = &c.snapshot()[&ip];
        assert_eq!((s.queries, s.blocked), (3, 1));
        assert_eq!(s.services["Netflix"].lookups, 1);
        assert_eq!(s.services.len(), 1, "unknown domains are not stored");
    }
}
