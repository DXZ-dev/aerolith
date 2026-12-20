//! DNS filtering: blocklists, allowlist, denylist, with an explanation for every decision.
//!
//! Precedence (highest first): user allowlist → user denylist → list exceptions (`@@`) → list blocks.
//! A rule for `example.com` also matches every subdomain; the most specific matching rule wins
//! within each tier.
pub mod custom;
pub mod parse;

use parse::{normalize_domain, parse_list, ParseReport, RuleKind};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "source_type", rename_all = "snake_case")]
pub enum RuleOrigin {
    UserAllow,
    UserDeny,
    List { list: Arc<str>, line: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Explanation {
    /// The rule domain that matched (may be a parent of the queried name).
    pub matched: String,
    pub rule: String,
    pub origin: RuleOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum Decision {
    Allow { because: Option<Explanation> },
    Block { because: Explanation },
}
impl Decision {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Decision::Block { .. })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ListSummary {
    pub name: String,
    pub report: ParseReport,
}

#[derive(Default)]
struct Tier {
    map: HashMap<String, Explanation>,
}
impl Tier {
    fn insert(&mut self, domain: String, e: Explanation) {
        self.map.entry(domain).or_insert(e);
    }
    /// Walks from the full name towards the root: most specific match first.
    fn lookup(&self, name: &str) -> Option<&Explanation> {
        let mut n = name;
        loop {
            if let Some(e) = self.map.get(n) {
                return Some(e);
            }
            n = n.split_once('.')?.1;
        }
    }
}

/// Immutable compiled filter. Build a new one and swap it atomically to update.
#[derive(Default)]
pub struct Filter {
    user_allow: Tier,
    user_deny: Tier,
    pattern_allow: custom::PatternSet,
    pattern_deny: custom::PatternSet,
    list_allow: Tier,
    list_block: Tier,
    lists: Vec<ListSummary>,
}

#[derive(Default)]
pub struct FilterBuilder {
    f: Filter,
    errors: Vec<String>,
}

impl FilterBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn user_allow<'a>(mut self, domains: impl IntoIterator<Item = &'a str>) -> Self {
        for d in domains {
            match normalize_domain(d) {
                Some(n) => self.f.user_allow.insert(
                    n.clone(),
                    Explanation {
                        matched: n,
                        rule: d.to_string(),
                        origin: RuleOrigin::UserAllow,
                    },
                ),
                None => self.errors.push(format!("invalid allowlist entry: {d}")),
            }
        }
        self
    }

    pub fn user_deny<'a>(mut self, domains: impl IntoIterator<Item = &'a str>) -> Self {
        for d in domains {
            match normalize_domain(d) {
                Some(n) => self.f.user_deny.insert(
                    n.clone(),
                    Explanation {
                        matched: n,
                        rule: d.to_string(),
                        origin: RuleOrigin::UserDeny,
                    },
                ),
                None => self.errors.push(format!("invalid denylist entry: {d}")),
            }
        }
        self
    }

    /// Your own rules in blocklist syntax (see `custom`). Valid lines are applied; the line
    /// errors are returned so the caller can show them.
    pub fn custom_rules(&mut self, text: &str) -> custom::CustomReport {
        let (rules, report) = custom::parse(text);
        let (mut allow_p, mut deny_p) = (vec![], vec![]);
        for r in rules {
            let e = |matched: String, text: String, allow: bool| Explanation {
                matched,
                rule: text,
                origin: if allow { RuleOrigin::UserAllow } else { RuleOrigin::UserDeny },
            };
            match r.kind {
                custom::Kind::Domain(d) => {
                    let ex = e(d.clone(), r.text, r.allow);
                    if r.allow {
                        self.f.user_allow.insert(d, ex)
                    } else {
                        self.f.user_deny.insert(d, ex)
                    }
                }
                custom::Kind::Pattern(re) => {
                    let ex = e(re.clone(), r.text, r.allow);
                    if r.allow { &mut allow_p } else { &mut deny_p }.push((re, ex));
                }
            }
        }
        self.f.pattern_allow.extend(allow_p);
        self.f.pattern_deny.extend(deny_p);
        report
    }

    /// Add a list's text. Returns its parse report (also kept in the filter for display).
    pub fn add_list(&mut self, name: &str, text: &str) -> ParseReport {
        let (rules, report) = parse_list(text);
        let list: Arc<str> = Arc::from(name);
        for r in rules {
            let e = Explanation {
                matched: r.domain.clone(),
                rule: r.text,
                origin: RuleOrigin::List {
                    list: list.clone(),
                    line: r.line_no,
                },
            };
            match r.kind {
                RuleKind::Block => self.f.list_block.insert(r.domain, e),
                RuleKind::Allow => self.f.list_allow.insert(r.domain, e),
            }
        }
        self.f.lists.push(ListSummary {
            name: name.to_string(),
            report: report.clone(),
        });
        report
    }

    /// Invalid user entries encountered so far.
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    pub fn build(self) -> Filter {
        self.f
    }
}

impl Filter {
    pub fn decide(&self, qname: &str) -> Decision {
        let name = qname.trim_end_matches('.').to_ascii_lowercase();
        if let Some(e) = self.user_allow.lookup(&name) {
            return Decision::Allow { because: Some(e.clone()) };
        }
        if let Some(e) = self.pattern_allow.find(&name) {
            return Decision::Allow { because: Some(e.clone()) };
        }
        if let Some(e) = self.user_deny.lookup(&name) {
            return Decision::Block { because: e.clone() };
        }
        if let Some(e) = self.pattern_deny.find(&name) {
            return Decision::Block { because: e.clone() };
        }
        if let Some(e) = self.list_allow.lookup(&name) {
            return Decision::Allow { because: Some(e.clone()) };
        }
        match self.list_block.lookup(&name) {
            Some(e) => Decision::Block { because: e.clone() },
            None => Decision::Allow { because: None },
        }
    }

    /// Number of distinct blocked domains across all lists and the denylist.
    pub fn blocked_domains(&self) -> usize {
        self.list_block.map.len() + self.user_deny.map.len()
    }

    pub fn lists(&self) -> &[ListSummary] {
        &self.lists
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter() -> Filter {
        let mut b = FilterBuilder::new().user_allow(["safe.ads.com"]).user_deny(["evil.org"]);
        b.add_list("L1", "0.0.0.0 ads.com\n||tracker.net^\n@@||cdn.tracker.net^\n");
        b.add_list("L2", "ads.com\nmore.net\n");
        b.build()
    }

    #[test]
    fn subdomains_blocked_with_explanation() {
        let f = filter();
        match f.decide("x.y.ADS.com.") {
            Decision::Block { because } => {
                assert_eq!(because.matched, "ads.com");
                assert_eq!(
                    because.origin,
                    RuleOrigin::List {
                        list: "L1".into(),
                        line: 1
                    }
                );
            }
            d => panic!("{d:?}"),
        }
    }

    #[test]
    fn precedence() {
        let f = filter();
        assert!(!f.decide("safe.ads.com").is_blocked(), "user allow beats lists");
        assert!(f.decide("www.evil.org").is_blocked(), "user deny");
        assert!(!f.decide("img.cdn.tracker.net").is_blocked(), "list exception");
        assert!(f.decide("tracker.net").is_blocked());
        assert!(!f.decide("example.com").is_blocked());
        assert_eq!(f.blocked_domains(), 4); // ads.com, tracker.net, more.net, evil.org
    }

    #[test]
    fn invalid_user_entries_reported() {
        let b = FilterBuilder::new().user_deny(["ok.com", "bad domain"]);
        assert_eq!(b.errors().len(), 1);
    }
}
