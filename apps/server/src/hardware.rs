//! What this machine is, and how AEROLITH sizes itself to it. It runs at every start (so a moved or
//! resized VPS is picked up) and at install time (`aerolithd --print-hardware`).
//!
//! Everything here is read from the system, never guessed: CPUs and memory honour the limits of
//! containers (LXC, Docker) and VPS plans, which `/proc/meminfo` alone would not show.
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Hardware {
    pub cpus: usize,
    pub cpu_model: Option<String>,
    /// Memory the machine has, and the memory this service may really use (smaller inside a limited container).
    pub memory_total: Option<u64>,
    pub memory_effective: Option<u64>,
    pub memory_limited_by_container: bool,
    pub disk_total: Option<u64>,
    pub disk_free: Option<u64>,
    /// `physical`, `kvm`, `vmware`, `lxc`, `docker`, … or `unknown`.
    pub kind: String,
    pub arch: &'static str,
}

/// How big a machine this is for DNS work.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Tuning {
    /// `small` (under 1 GiB or one CPU), `medium` or `large`.
    pub tier: &'static str,
    pub cache_profile: &'static str,
    /// Recent queries kept in memory for the query log.
    pub query_log_entries: usize,
    /// Rules the blocklists can hold comfortably (a guide, not a limit).
    pub comfortable_rules: u64,
    pub notes: Vec<String>,
}

fn read(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn meminfo_total() -> Option<u64> {
    read("/proc/meminfo")?
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse::<u64>().ok())
        .map(|k| k * 1024)
}

/// The memory limit of this container or service, if there is a real one.
fn cgroup_memory_limit() -> Option<u64> {
    aerolith_core::settings::memory_limit()
}

/// CPU quota of a container in whole CPUs (rounded up), if one is set.
fn cgroup_cpu_quota() -> Option<usize> {
    let s = read("/sys/fs/cgroup/cpu.max")?;
    let mut it = s.split_whitespace();
    let (q, p) = (it.next()?, it.next()?);
    let (q, p) = (q.parse::<f64>().ok()?, p.parse::<f64>().ok()?);
    (q > 0.0 && p > 0.0).then(|| (q / p).ceil().max(1.0) as usize)
}

pub fn effective_memory() -> Option<u64> {
    aerolith_core::settings::total_memory()
}

/// Detected once per run, with the sizing that follows from it.
pub fn current(data_dir: &Path) -> &'static (Hardware, Tuning) {
    static H: std::sync::OnceLock<(Hardware, Tuning)> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        let hw = detect(data_dir);
        let t = plan(&hw);
        (hw, t)
    })
}

fn kind() -> String {
    if let Some(c) = read("/run/systemd/container")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return c;
    }
    if Path::new("/.dockerenv").exists() {
        return "docker".into();
    }
    if read("/proc/1/environ").is_some_and(|e| e.split('\0').any(|v| v == "container=lxc")) {
        return "lxc".into();
    }
    let dmi = format!(
        "{} {}",
        read("/sys/class/dmi/id/sys_vendor").unwrap_or_default().trim(),
        read("/sys/class/dmi/id/product_name").unwrap_or_default().trim()
    )
    .to_lowercase();
    for (needle, name) in [
        ("kvm", "kvm"),
        ("qemu", "kvm"),
        ("vmware", "vmware"),
        ("virtualbox", "virtualbox"),
        ("xen", "xen"),
        ("amazon", "aws"),
        ("google", "gcp"),
        ("microsoft", "hyper-v"),
        ("digitalocean", "digitalocean"),
        ("hetzner", "hetzner"),
        ("openstack", "openstack"),
    ] {
        if dmi.contains(needle) {
            return name.into();
        }
    }
    if read("/proc/cpuinfo").is_some_and(|c| {
        c.lines()
            .any(|l| l.starts_with("flags") && l.split_whitespace().any(|f| f == "hypervisor"))
    }) {
        return "virtual machine".into();
    }
    if dmi.trim().is_empty() {
        "unknown".into()
    } else {
        "physical".into()
    }
}

fn cpu_model() -> Option<String> {
    read("/proc/cpuinfo")?.lines().find_map(|l| {
        l.strip_prefix("model name")
            .and_then(|r| r.split_once(':'))
            .map(|(_, v)| v.trim().to_string())
    })
}

pub fn detect(data_dir: &Path) -> Hardware {
    let seen = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let cpus = cgroup_cpu_quota().map_or(seen, |q| q.min(seen)).max(1);
    let (total, limit) = (meminfo_total(), cgroup_memory_limit());
    let limited = matches!((total, limit), (Some(t), Some(l)) if l < t);
    let (dt, df) = crate::insight::disk_usage(data_dir).map_or((None, None), |(t, f)| (Some(t), Some(f)));
    Hardware {
        cpus,
        cpu_model: cpu_model(),
        memory_total: total,
        memory_effective: effective_memory(),
        memory_limited_by_container: limited,
        disk_total: dt,
        disk_free: df,
        kind: kind(),
        arch: std::env::consts::ARCH,
    }
}

const GIB: u64 = 1 << 30;

/// The sizing for `hw`. Pure, so it can be tested with any machine.
pub fn plan(hw: &Hardware) -> Tuning {
    let mem = hw.memory_effective;
    let small = mem.is_some_and(|m| m < GIB) || hw.cpus <= 1;
    let large = mem.is_some_and(|m| m >= 3 * GIB) && hw.cpus >= 4;
    let tier = if small {
        "small"
    } else if large {
        "large"
    } else {
        "medium"
    };
    let cache_profile = match aerolith_core::settings::auto_cache_profile(mem) {
        aerolith_core::config::CacheProfile::LowMemory => "low_memory",
        aerolith_core::config::CacheProfile::Balanced => "balanced",
        _ => "maximum_performance",
    };
    let (query_log_entries, comfortable_rules) = match tier {
        "small" => (5_000, 300_000),
        "medium" => (20_000, 1_500_000),
        _ => (50_000, 4_000_000),
    };
    let mut notes = Vec::new();
    if hw.memory_limited_by_container {
        notes.push("Memory is limited by the container or plan, so sizing follows that limit, not the host's RAM.".to_string());
    }
    if mem.is_none() {
        notes.push("Memory could not be read: a balanced profile is used.".to_string());
    }
    if small {
        notes.push(
            "A small machine: the cache and the query log are kept small. Prefer one or two compact blocklists over the largest ones."
                .to_string(),
        );
    }
    if hw.disk_free.is_some_and(|f| f < GIB) {
        notes.push("Less than 1 GiB of disk is free: keep the query log in memory and backups few.".to_string());
    }
    Tuning {
        tier,
        cache_profile,
        query_log_entries,
        comfortable_rules,
        notes,
    }
}

/// Plain-text summary for the installer and `--print-hardware`.
pub fn summary(hw: &Hardware, t: &Tuning) -> String {
    let gib = |b: Option<u64>| b.map_or("unknown".to_string(), |v| format!("{:.1} GiB", v as f64 / GIB as f64));
    format!(
        "machine={}\ncpus={}\ncpu_model={}\nmemory_total={}\nmemory_usable={}{}\ndisk_free={}\narch={}\ntier={}\ncache_profile={}\nquery_log_entries={}\ncomfortable_rules={}\n{}",
        hw.kind,
        hw.cpus,
        hw.cpu_model.as_deref().unwrap_or("unknown"),
        gib(hw.memory_total),
        gib(hw.memory_effective),
        if hw.memory_limited_by_container { " (limited by the container or plan)" } else { "" },
        gib(hw.disk_free),
        hw.arch,
        t.tier,
        t.cache_profile,
        t.query_log_entries,
        t.comfortable_rules,
        t.notes.iter().map(|n| format!("note={n}\n")).collect::<String>(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hw(cpus: usize, mem_gib: f64, free_gib: f64) -> Hardware {
        Hardware {
            cpus,
            cpu_model: None,
            memory_total: Some((mem_gib * GIB as f64) as u64),
            memory_effective: Some((mem_gib * GIB as f64) as u64),
            memory_limited_by_container: false,
            disk_total: None,
            disk_free: Some((free_gib * GIB as f64) as u64),
            kind: "kvm".into(),
            arch: "x86_64",
        }
    }

    #[test]
    fn sizes_to_the_machine() {
        let small = plan(&hw(1, 0.5, 10.0));
        assert_eq!(
            (small.tier, small.cache_profile, small.query_log_entries),
            ("small", "low_memory", 5_000)
        );
        let mid = plan(&hw(2, 2.0, 10.0));
        assert_eq!((mid.tier, mid.cache_profile, mid.query_log_entries), ("medium", "balanced", 20_000));
        let big = plan(&hw(8, 16.0, 100.0));
        assert_eq!(
            (big.tier, big.cache_profile, big.query_log_entries),
            ("large", "maximum_performance", 50_000)
        );
        assert!(small.comfortable_rules < mid.comfortable_rules && mid.comfortable_rules < big.comfortable_rules);
    }

    #[test]
    fn one_cpu_is_small_even_with_memory_and_low_disk_is_noted() {
        assert_eq!(plan(&hw(1, 8.0, 10.0)).tier, "small");
        assert!(plan(&hw(4, 8.0, 0.4)).notes.iter().any(|n| n.contains("disk")));
        let mut h = hw(2, 2.0, 10.0);
        h.memory_limited_by_container = true;
        assert!(plan(&h).notes.iter().any(|n| n.contains("container")));
    }

    #[test]
    fn unknown_memory_gets_a_balanced_profile_and_says_so() {
        let mut h = hw(2, 2.0, 10.0);
        h.memory_effective = None;
        let t = plan(&h);
        assert_eq!(t.cache_profile, "balanced");
        assert!(t.notes.iter().any(|n| n.contains("could not be read")));
    }

    #[test]
    fn summary_lists_the_decisions() {
        let h = hw(2, 2.0, 10.0);
        let s = summary(&h, &plan(&h));
        assert!(s.contains("tier=medium") && s.contains("cache_profile=balanced") && s.contains("cpus=2"));
    }
}
