//! Line-oriented blocklist parsing. List content is treated strictly as data.
use serde::Serialize;

/// Hard limits that protect against hostile or broken sources.
pub const MAX_LINE_LEN: usize = 1024;
pub const MAX_RULES_PER_LIST: usize = 5_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleKind {
    /// Blocks the name and all its subdomains (`||example.com^`, hosts entries, plain domains).
    Block,
    /// Exception (`@@||example.com^`).
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRule {
    pub kind: RuleKind,
    pub domain: String,
    pub line_no: usize,
    pub text: String,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ParseReport {
    pub lines: usize,
    pub rules: usize,
    pub comments_or_blank: usize,
    pub duplicates: usize,
    /// Syntactically invalid lines (bad domain, oversized line).
    pub malformed: usize,
    /// Valid syntax for another tool but not supported for DNS filtering (cosmetic, path rules, ...).
    pub unsupported: usize,
    pub first_errors: Vec<String>,
}

const HOSTS_SINKS: &[&str] = &["0.0.0.0", "127.0.0.1", "::", "::1", "0", "::0"];
const IGNORED_HOST_NAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
];

/// Normalise and validate a domain name (lowercase, no trailing dot, LDH labels, 1..=253 chars).
pub fn normalize_domain(s: &str) -> Option<String> {
    let d = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 || d.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let ok = d.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !l.starts_with('-')
            && !l.ends_with('-')
    });
    ok.then_some(d)
}

enum Line {
    Skip,
    Rule(RuleKind, String),
    Malformed,
    Unsupported,
}

fn classify(line: &str) -> Line {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
        return Line::Skip;
    }
    // Strip trailing inline comments in hosts/domain lists.
    let line = line.split(" #").next().unwrap_or(line).trim();

    // ||domain^ (adblock-style DNS syntax).
    if line.starts_with("||") || line.starts_with("@@||") {
        let (kind, rest) = match line.strip_prefix("@@") {
            Some(r) => (RuleKind::Allow, r),
            None => (RuleKind::Block, line),
        };
        let body = &rest[2..];
        let (pattern, m) = body.split_once('$').unwrap_or((body, ""));
        let domain = pattern.strip_suffix('^').unwrap_or(pattern);
        // Only the bare form or `$important` is DNS-meaningful here; other modifiers are unsupported.
        // Patterns that match part of a name (`||ads-`, `||tracker.`, wildcards) are unsupported too.
        if !(m.is_empty() || m == "important")
            || domain.contains(['/', '*', '^', '|', ':'])
            || domain.ends_with(['.', '-'])
            || domain.starts_with(['.', '-'])
        {
            return Line::Unsupported;
        }
        // `||203.0.113.5^` blocks an IP address: meaningful only for filters that look at answers,
        // not for name-based DNS blocking.
        if domain.parse::<std::net::IpAddr>().is_ok() || domain.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().is_ok() {
            return Line::Unsupported;
        }
        return match normalize_domain(domain) {
            Some(d) => Line::Rule(kind, d),
            None => Line::Malformed,
        };
    }
    if line.contains("##") || line.contains("#@#") || line.starts_with('/') || line.contains('$') || line.starts_with('|') {
        return Line::Unsupported;
    }
    // Basic patterns without `||` (`.example.^`, `-tracker.net^`, `://host^`, `ads.example^`)
    // match parts of names, which name-based DNS blocking cannot do exactly.
    if line.contains('^') || line.starts_with(['.', '-']) || line.starts_with("://") {
        return Line::Unsupported;
    }

    let mut parts = line.split_whitespace();
    let first = parts.next().unwrap_or("");
    // Scoped IPv6 addresses (`fe80::1%lo0`) are valid hosts-file syntax but never a block.
    let scoped_v6 = first.split_once('%').is_some_and(|(a, _)| a.parse::<std::net::Ipv6Addr>().is_ok());
    if scoped_v6 {
        return Line::Unsupported;
    }
    if HOSTS_SINKS.contains(&first) || first.parse::<std::net::IpAddr>().is_ok() {
        // hosts format: one or more names after the address
        let names: Vec<&str> = parts.collect();
        if names.is_empty() {
            return Line::Malformed;
        }
        if !HOSTS_SINKS.contains(&first) {
            // A hosts entry pointing to a real IP is a redirect, not a block.
            return Line::Unsupported;
        }
        let name = names[0];
        if IGNORED_HOST_NAMES.contains(&name) {
            return Line::Skip;
        }
        return match normalize_domain(name) {
            Some(d) => Line::Rule(RuleKind::Block, d),
            None => Line::Malformed,
        };
    }
    if parts.next().is_some() {
        return Line::Malformed;
    }
    match normalize_domain(first.trim_start_matches("*.")) {
        Some(d) => Line::Rule(RuleKind::Block, d),
        None => Line::Malformed,
    }
}

/// Parse a list. Returns rules (deduplicated within the list) and a report.
pub fn parse_list(text: &str) -> (Vec<ParsedRule>, ParseReport) {
    let mut report = ParseReport::default();
    let mut seen = std::collections::HashSet::new();
    let mut rules = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        report.lines += 1;
        let err = |r: &mut ParseReport, what: &str| {
            if r.first_errors.len() < 20 {
                r.first_errors
                    .push(format!("line {}: {what}: {}", i + 1, raw.chars().take(80).collect::<String>()));
            }
        };
        if raw.len() > MAX_LINE_LEN {
            report.malformed += 1;
            err(&mut report, "line too long");
            continue;
        }
        match classify(raw) {
            Line::Skip => report.comments_or_blank += 1,
            Line::Malformed => {
                report.malformed += 1;
                err(&mut report, "malformed");
            }
            Line::Unsupported => report.unsupported += 1,
            Line::Rule(kind, domain) => {
                if !seen.insert((kind == RuleKind::Allow, domain.clone())) {
                    report.duplicates += 1;
                    continue;
                }
                if rules.len() >= MAX_RULES_PER_LIST {
                    err(&mut report, "rule limit reached; remaining lines ignored");
                    break;
                }
                rules.push(ParsedRule {
                    kind,
                    domain,
                    line_no: i + 1,
                    text: raw.trim().to_string(),
                });
            }
        }
    }
    report.rules = rules.len();
    (rules, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_formats() {
        let text = "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 localhost\n||tracker.net^\n@@||good.tracker.net^\nplain.org\n*.wild.io\nexample.com##.banner\n||x.com/path^\nnot a domain!\n1.2.3.4 redirect.com\n0.0.0.0 ads.example.com\n";
        let (rules, r) = parse_list(text);
        let ds: Vec<_> = rules.iter().map(|r| (r.kind.clone(), r.domain.as_str())).collect();
        assert_eq!(
            ds,
            vec![
                (RuleKind::Block, "ads.example.com"),
                (RuleKind::Block, "tracker.net"),
                (RuleKind::Allow, "good.tracker.net"),
                (RuleKind::Block, "plain.org"),
                (RuleKind::Block, "wild.io"),
            ]
        );
        assert_eq!(r.duplicates, 1);
        assert_eq!(r.unsupported, 3);
        assert_eq!(r.malformed, 1);
        assert_eq!(r.comments_or_blank, 2);
    }

    #[test]
    fn stevenblack_header_lines() {
        let (rules, r) = parse_list(
            "127.0.0.1 localhost\n::1 ip6-localhost\nfe80::1%lo0 localhost\nff02::1 ip6-allnodes\n0.0.0.0 0.0.0.0\n0.0.0.0 ad.test\n",
        );
        assert_eq!(rules.len(), 1);
        assert_eq!((r.malformed, r.unsupported), (0, 2));
        let (_, r) = parse_list("||89.127.233.127^\n||[2001:db8::1]^\n");
        assert_eq!((r.rules, r.malformed, r.unsupported), (0, 0, 2));
        // Part-of-name patterns are unsupported; `$important` without `^` is a normal rule.
        let (rules, r) = parse_list(
            "||countly-\n||tracker.\n.ads.example^\n-telemetry.example^\n://x.example^\nads.example^\n||deloton.com$important\n",
        );
        assert_eq!((r.rules, r.malformed, r.unsupported), (1, 0, 6));
        assert_eq!(rules[0].domain, "deloton.com");
    }

    #[test]
    fn rejects_bad_domains() {
        assert!(normalize_domain("-bad.com").is_none());
        assert!(normalize_domain("1.2.3.4").is_none());
        assert!(normalize_domain(&"a".repeat(64)).is_none());
        assert_eq!(normalize_domain("Example.COM.").as_deref(), Some("example.com"));
    }
}
