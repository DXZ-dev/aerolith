//! Local DNS: your own names (rewrites), forwarding of some domains to another server (for example
//! your router's `.lan`), and safe search. Rewrites win over blocklists and the cache.
use std::net::{IpAddr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(IpAddr),
    /// The name is answered as an alias of this name, which is then resolved normally.
    Cname(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewrite {
    /// `nas.home` or `*.home` (any name below `home`, not `home` itself).
    pub name: String,
    pub target: Target,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    /// Domain and everything below it.
    pub domain: String,
    pub server: SocketAddr,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Local<'a> {
    Rewrite(&'a Target),
    Forward(SocketAddr),
}

#[derive(Debug, Default, Clone)]
pub struct LocalDns {
    pub rewrites: Vec<Rewrite>,
    pub forwards: Vec<Forward>,
}

/// Names that make search engines return only safe results, from the engines' own documentation.
pub const SAFE_SEARCH: &[(&str, &str)] = &[
    ("www.bing.com", "strict.bing.com"),
    ("www.youtube.com", "restrict.youtube.com"),
    ("m.youtube.com", "restrict.youtube.com"),
    ("youtubei.googleapis.com", "restrict.youtube.com"),
    ("youtube.googleapis.com", "restrict.youtube.com"),
    ("www.youtube-nocookie.com", "restrict.youtube.com"),
    ("duckduckgo.com", "safe.duckduckgo.com"),
    ("www.duckduckgo.com", "safe.duckduckgo.com"),
];
const GOOGLE_TLDS: &[&str] = &[
    "com", "es", "com.mx", "com.ar", "cl", "com.co", "com.pe", "com.ve", "com.ec", "com.uy", "com.bo", "com.py", "co.uk", "de", "fr", "it",
    "com.br", "ca", "co.in", "com.au", "co.jp", "pt", "nl", "ru", "pl",
];

impl LocalDns {
    pub fn with_safe_search(mut self) -> Self {
        for (n, t) in SAFE_SEARCH {
            self.rewrites.push(Rewrite {
                name: (*n).into(),
                target: Target::Cname((*t).into()),
            });
        }
        for tld in GOOGLE_TLDS {
            self.rewrites.push(Rewrite {
                name: format!("www.google.{tld}"),
                target: Target::Cname("forcesafesearch.google.com".into()),
            });
            if *tld == "com" {
                self.rewrites.push(Rewrite {
                    name: "google.com".into(),
                    target: Target::Cname("forcesafesearch.google.com".into()),
                });
            }
        }
        self
    }

    pub fn is_empty(&self) -> bool {
        self.rewrites.is_empty() && self.forwards.is_empty()
    }

    /// What applies to `name` (lower case, no trailing dot): an exact rewrite first, then the most
    /// specific wildcard, then forwarding by domain.
    pub fn lookup(&self, name: &str) -> Option<Local<'_>> {
        if let Some(r) = self.rewrites.iter().find(|r| r.name == name) {
            return Some(Local::Rewrite(&r.target));
        }
        let wild = self
            .rewrites
            .iter()
            .filter_map(|r| {
                let base = r.name.strip_prefix("*.")?;
                (name.len() > base.len() + 1 && name.ends_with(base) && name.as_bytes()[name.len() - base.len() - 1] == b'.')
                    .then_some((base.len(), &r.target))
            })
            .max_by_key(|(l, _)| *l);
        if let Some((_, t)) = wild {
            return Some(Local::Rewrite(t));
        }
        self.forwards
            .iter()
            .filter(|f| {
                name == f.domain
                    || (name.len() > f.domain.len()
                        && name.ends_with(&f.domain)
                        && name.as_bytes()[name.len() - f.domain.len() - 1] == b'.')
            })
            .max_by_key(|f| f.domain.len())
            .map(|f| Local::Forward(f.server))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ld() -> LocalDns {
        LocalDns {
            rewrites: vec![
                Rewrite {
                    name: "nas.home".into(),
                    target: Target::Ip("192.168.1.50".parse().unwrap()),
                },
                Rewrite {
                    name: "*.apps.home".into(),
                    target: Target::Ip("192.168.1.60".parse().unwrap()),
                },
                Rewrite {
                    name: "*.home".into(),
                    target: Target::Ip("192.168.1.70".parse().unwrap()),
                },
            ],
            forwards: vec![Forward {
                domain: "lan".into(),
                server: "192.168.1.1:53".parse().unwrap(),
            }],
        }
    }

    #[test]
    fn exact_then_most_specific_wildcard_then_forward() {
        let l = ld();
        assert_eq!(
            l.lookup("nas.home"),
            Some(Local::Rewrite(&Target::Ip("192.168.1.50".parse().unwrap())))
        );
        assert_eq!(
            l.lookup("x.apps.home"),
            Some(Local::Rewrite(&Target::Ip("192.168.1.60".parse().unwrap())))
        );
        assert_eq!(
            l.lookup("other.home"),
            Some(Local::Rewrite(&Target::Ip("192.168.1.70".parse().unwrap())))
        );
        assert_eq!(l.lookup("home"), None, "a wildcard does not cover its own base");
        assert_eq!(l.lookup("printer.lan"), Some(Local::Forward("192.168.1.1:53".parse().unwrap())));
        assert_eq!(l.lookup("lan"), Some(Local::Forward("192.168.1.1:53".parse().unwrap())));
        assert_eq!(l.lookup("notlan"), None);
        assert_eq!(l.lookup("evilhome"), None);
    }

    #[test]
    fn safe_search_covers_the_big_engines() {
        let l = LocalDns::default().with_safe_search();
        assert!(matches!(l.lookup("www.google.com"), Some(Local::Rewrite(Target::Cname(t))) if t == "forcesafesearch.google.com"));
        assert!(matches!(l.lookup("www.bing.com"), Some(Local::Rewrite(Target::Cname(t))) if t == "strict.bing.com"));
        assert!(l.lookup("mail.google.com").is_none());
    }
}
