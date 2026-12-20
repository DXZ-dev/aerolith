//! Your own rules, one per line, in a small blocklist syntax that DNS can honour exactly:
//!
//! ```text
//! ! a comment (also lines starting with #)
//! ||ads.example.com^        block the domain and its subdomains
//! example.org               same, plain
//! @@||good.example.com^     never block (exception)
//! *tracker*.example.com     wildcard: * is any run of letters, digits, dots and dashes
//! /^ad[0-9]+\.example\.com$/   regular expression on the whole name (case-insensitive)
//! @@/^cdn[0-9]+\.example\.com$/   exception by regular expression
//! ```
//! Anything that needs more than the name (`$important`, paths, cosmetic rules) is rejected with
//! the line number instead of being silently ignored. Regular expressions run in linear time.
use crate::parse::normalize_domain;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Serialize;

pub const MAX_RULES: usize = 5000;
pub const MAX_PATTERNS: usize = 500;
pub const MAX_PATTERN_LEN: usize = 300;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
const REGEX_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Domain(String),
    /// A regular expression (wildcards are converted to one).
    Pattern(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub allow: bool,
    pub kind: Kind,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct CustomReport {
    pub rules: usize,
    pub domains: usize,
    pub patterns: usize,
    pub errors: Vec<String>,
}

fn compile(re: &str) -> Result<Regex, String> {
    RegexBuilder::new(re)
        .case_insensitive(true)
        .size_limit(REGEX_BYTES)
        .dfa_size_limit(REGEX_BYTES * 4)
        .build()
        .map_err(|e| {
            let m = e.to_string();
            // the regex crate's multi-line messages are long: keep the useful last line
            m.lines().last().unwrap_or("invalid expression").trim().to_string()
        })
}

fn wildcard_to_regex(p: &str, subdomains: bool) -> String {
    let body: Vec<String> = p.split('*').map(regex::escape).collect();
    let body = body.join("[a-z0-9._-]*");
    if subdomains {
        format!("^(?:.*\\.)?{body}$")
    } else {
        format!("^{body}$")
    }
}

/// Parses the text into rules and a report; invalid lines are listed in `errors` and skipped.
pub fn parse(text: &str) -> (Vec<Rule>, CustomReport) {
    let mut rep = CustomReport::default();
    let mut rules = vec![];
    if text.len() > MAX_TEXT_BYTES {
        rep.errors.push(format!("the rules are larger than {} KB", MAX_TEXT_BYTES / 1024));
        return (rules, rep);
    }
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let err = |rep: &mut CustomReport, m: &str| {
            rep.errors
                .push(format!("line {n}: {m}: {}", line.chars().take(60).collect::<String>()))
        };
        if rules.len() >= MAX_RULES {
            err(&mut rep, "too many rules");
            break;
        }
        let (allow, body) = match line.strip_prefix("@@") {
            Some(b) => (true, b),
            None => (false, line),
        };
        // regular expression
        if body.len() >= 2 && body.starts_with('/') && body.ends_with('/') {
            let re = &body[1..body.len() - 1];
            if re.is_empty() || re.len() > MAX_PATTERN_LEN {
                err(&mut rep, "expression is empty or longer than 300 characters");
                continue;
            }
            if let Err(m) = compile(re) {
                err(&mut rep, &format!("invalid expression ({m})"));
                continue;
            }
            rep.patterns += 1;
            rules.push(Rule {
                allow,
                kind: Kind::Pattern(re.to_string()),
                text: line.to_string(),
            });
            continue;
        }
        if body.contains('$') || body.contains('/') || body.contains("##") || body.contains(' ') {
            err(&mut rep, "needs more than a domain name, which DNS cannot do");
            continue;
        }
        let subdomains = body.starts_with("||");
        let core = body.trim_start_matches('|').trim_end_matches('^').trim_end_matches('|');
        if core.contains('*') {
            let core = core.to_ascii_lowercase();
            if !core
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'*' | b'.' | b'-' | b'_'))
                || core.replace('*', "").is_empty()
            {
                err(&mut rep, "wildcard has characters a domain cannot have, or no fixed part");
                continue;
            }
            rep.patterns += 1;
            rules.push(Rule {
                allow,
                kind: Kind::Pattern(wildcard_to_regex(&core, subdomains)),
                text: line.to_string(),
            });
            continue;
        }
        match normalize_domain(core) {
            Some(d) => {
                rep.domains += 1;
                rules.push(Rule {
                    allow,
                    kind: Kind::Domain(d),
                    text: line.to_string(),
                });
            }
            None => err(&mut rep, "not a valid domain"),
        }
    }
    if rep.patterns > MAX_PATTERNS {
        rep.errors.push(format!("at most {MAX_PATTERNS} expression or wildcard rules"));
    }
    rep.rules = rules.len();
    (rules, rep)
}

/// Compiled expressions of one kind (allow or deny), checked together in one pass.
#[derive(Default)]
pub struct PatternSet {
    set: Option<RegexSet>,
    info: Vec<crate::Explanation>,
}

impl PatternSet {
    pub fn extend(&mut self, items: Vec<(String, crate::Explanation)>) {
        if items.is_empty() {
            return;
        }
        let (pats, info): (Vec<_>, Vec<_>) = items.into_iter().unzip();
        // Each pattern was compiled alone when the text was parsed; the set shares those limits.
        match RegexSetBuilder::new(&pats)
            .case_insensitive(true)
            .size_limit(REGEX_BYTES * 8)
            .dfa_size_limit(REGEX_BYTES * 16)
            .build()
        {
            Ok(s) => {
                self.set = Some(s);
                self.info = info;
            }
            Err(_) => {
                self.set = None;
                self.info.clear();
            }
        }
    }

    pub fn find(&self, name: &str) -> Option<&crate::Explanation> {
        let i = self.set.as_ref()?.matches(name).iter().next()?;
        self.info.get(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decision, FilterBuilder, RuleOrigin};

    fn filter(text: &str) -> (crate::Filter, CustomReport) {
        let mut b = FilterBuilder::new();
        let r = b.custom_rules(text);
        (b.build(), r)
    }

    #[test]
    fn syntax_covers_domains_wildcards_and_expressions() {
        let (f, r) = filter(
            "! mine\n||ads.example.com^\nplain.org\n@@||ok.ads.example.com^\n*tracker*.example.net\n||wild*.shop.io\n/^ad[0-9]+\\.site\\.com$/\n@@/^ad7\\.site\\.com$/\n",
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!((r.rules, r.domains, r.patterns), (7, 3, 4));
        assert!(f.decide("x.ads.example.com").is_blocked());
        assert!(!f.decide("ok.ads.example.com").is_blocked(), "exception wins");
        assert!(f.decide("plain.org").is_blocked());
        assert!(f.decide("my-tracker-1.example.net").is_blocked(), "wildcard on the whole name");
        assert!(!f.decide("tracker.example.net.evil.com").is_blocked());
        assert!(f.decide("www.wild42.shop.io").is_blocked(), "|| keeps subdomains");
        assert!(f.decide("AD12.site.com").is_blocked(), "expression, case-insensitive");
        assert!(!f.decide("ad7.site.com").is_blocked(), "expression exception");
        assert!(!f.decide("xad12.site.com").is_blocked(), "anchored");
    }

    #[test]
    fn explains_which_line_matched() {
        let (f, _) = filter("/^ad[0-9]+\\.site\\.com$/\n");
        match f.decide("ad3.site.com") {
            Decision::Block { because } => {
                assert_eq!(because.origin, RuleOrigin::UserDeny);
                assert_eq!(because.rule, "/^ad[0-9]+\\.site\\.com$/");
            }
            d => panic!("{d:?}"),
        }
    }

    #[test]
    fn bad_lines_are_reported_with_numbers() {
        let (_, r) = filter("ok.com\n||x.com$important\n/(/\nbad domain\n@@*\n/a/b\n");
        assert_eq!(r.rules, 1);
        assert_eq!(r.errors.len(), 5, "{:?}", r.errors);
        assert!(r.errors[0].starts_with("line 2:"));
        assert!(r.errors[1].starts_with("line 3:") && r.errors[1].contains("invalid expression"));
    }

    #[test]
    fn expressions_cannot_hang_the_server() {
        // catastrophic backtracking patterns are harmless in a linear-time engine
        let (f, r) = filter("/^(a+)+$/\n");
        assert!(r.errors.is_empty());
        let long = "a".repeat(200) + "!";
        let t = std::time::Instant::now();
        let _ = f.decide(&long);
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        // a huge repetition is refused at compile time
        let (_, r) = filter("/a{1000}{1000}{1000}/\n");
        assert!(!r.errors.is_empty());
    }
}
