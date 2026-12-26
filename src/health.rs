//! Low-risk aggregate OS-visible health telemetry only. No process names,
//! arguments, file paths, user names, network addresses or hardware IDs.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HealthMetrics {
    pub cpu_basis_points: Option<u16>,
    pub memory_total_bytes: u64,
    pub memory_available_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_creations_per_second: Option<u32>,
}
impl HealthMetrics {
    pub fn validate(&self) -> Result<(), String> {
        if self.cpu_basis_points.is_some_and(|v| v > 10_000)
            || self.memory_total_bytes == 0
            || self.memory_available_bytes > self.memory_total_bytes
            || self.memory_total_bytes > 1u64 << 52
            || self
                .task_creations_per_second
                .is_some_and(|v| v > 1_000_000)
        {
            return Err("métricas de saúde inválidas".into());
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy)]
struct CpuCounters {
    total: u64,
    idle: u64,
}
#[derive(Default)]
pub struct SystemSampler {
    previous: Option<CpuCounters>,
    previous_tasks: Option<(u64, std::time::Instant)>,
}
impl SystemSampler {
    /// First CPU reading is unavailable, rather than a fabricated percentage.
    /// Memory is the OS-visible aggregate, which may exceed the container quota.
    pub fn sample(&mut self) -> Option<HealthMetrics> {
        let (cpu, total, available, tasks) = read_os()?;
        let now = std::time::Instant::now();
        let task_creations_per_second =
            tasks
                .zip(self.previous_tasks)
                .and_then(|(current, (previous, stamp))| {
                    task_rate(
                        previous,
                        current,
                        now.saturating_duration_since(stamp).as_millis(),
                    )
                });
        self.previous_tasks = tasks.map(|count| (count, now));
        let cpu_basis_points = self.previous.and_then(|previous| cpu_usage(previous, cpu));
        self.previous = Some(cpu);
        let sample = HealthMetrics {
            cpu_basis_points,
            memory_total_bytes: total,
            memory_available_bytes: available,
            task_creations_per_second,
        };
        sample.validate().ok()?;
        Some(sample)
    }
}
fn task_rate(previous: u64, current: u64, millis: u128) -> Option<u32> {
    if !(100..=60_000).contains(&millis) {
        return None;
    }
    let delta = current.checked_sub(previous)?;
    let rate = u128::from(delta) * 1000 / millis;
    if rate > 1_000_000 {
        return None;
    }
    Some(rate as u32)
}
#[cfg(any(target_os = "linux", test))]
fn parse_tasks(text: &str) -> Option<u64> {
    let mut found = None;
    for line in text.lines() {
        let mut f = line.split_whitespace();
        if f.next() == Some("processes") {
            if found.is_some() {
                return None;
            }
            found = Some(f.next()?.parse().ok()?);
            if f.next().is_some() {
                return None;
            }
        }
    }
    found
}
fn cpu_usage(previous: CpuCounters, current: CpuCounters) -> Option<u16> {
    let total = current.total.checked_sub(previous.total)?;
    let idle = current.idle.checked_sub(previous.idle)?;
    if total == 0 || idle > total {
        return None;
    }
    Some(((u128::from(total - idle) * 10_000) / u128::from(total)) as u16)
}
#[cfg(any(target_os = "linux", test))]
fn parse_cpu(line: &str) -> Option<CpuCounters> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // Linux aggregate user,nice,system,idle,iowait,irq,softirq,steal.
    // guest values are already included in user/nice; do not double count.
    let values = fields
        .take(8)
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if values.len() < 4 {
        return None;
    }
    let total = values
        .iter()
        .try_fold(0u64, |sum, &value| sum.checked_add(value))?;
    let idle = values[3].checked_add(*values.get(4).unwrap_or(&0))?;
    Some(CpuCounters { total, idle })
}
#[cfg(any(target_os = "linux", test))]
fn parse_memory(text: &str) -> Option<(u64, u64)> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let slot = match fields.next() {
            Some("MemTotal:") => &mut total,
            Some("MemAvailable:") => &mut available,
            _ => continue,
        };
        let value = fields.next()?.parse::<u64>().ok()?.checked_mul(1024)?;
        if fields.next()? != "kB" || slot.is_some() {
            return None;
        }
        *slot = Some(value);
    }
    let (total, available) = (total?, available?);
    if total == 0 || available > total {
        return None;
    }
    Some((total, available))
}
#[cfg(target_os = "linux")]
fn read_os() -> Option<(CpuCounters, u64, u64, Option<u64>)> {
    use std::io::Read;
    let mut stat = String::new();
    std::fs::File::open("/proc/stat")
        .ok()?
        .take(262144)
        .read_to_string(&mut stat)
        .ok()?;
    let cpu = parse_cpu(stat.lines().next()?)?;
    let tasks = parse_tasks(&stat);
    let mut text = String::new();
    std::fs::File::open("/proc/meminfo")
        .ok()?
        .take(16384)
        .read_to_string(&mut text)
        .ok()?;
    let (total, available) = parse_memory(&text)?;
    Some((cpu, total, available, tasks))
}
#[cfg(windows)]
fn read_os() -> Option<(CpuCounters, u64, u64, Option<u64>)> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX},
            Threading::GetSystemTimes,
        },
    };
    let mut idle: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel: FILETIME = unsafe { std::mem::zeroed() };
    let mut user: FILETIME = unsafe { std::mem::zeroed() };
    // GetSystemTimes includes idle in kernel time.
    if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
        return None;
    }
    fn value(t: FILETIME) -> u64 {
        (u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)
    }
    let total = value(kernel).checked_add(value(user))?;
    let idle = value(idle);
    let mut memory: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    memory.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return None;
    }
    Some((
        CpuCounters { total, idle },
        memory.ullTotalPhys,
        memory.ullAvailPhys,
        None,
    ))
}
#[cfg(not(any(windows, target_os = "linux")))]
fn read_os() -> Option<(CpuCounters, u64, u64, Option<u64>)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cpu_delta_uses_real_counters_and_rejects_reset() {
        let a = parse_cpu("cpu 10 0 5 80 5 0 0 0 5 0").unwrap();
        let b = parse_cpu("cpu 20 0 10 85 5 0 0 0 10 0").unwrap();
        assert_eq!(cpu_usage(a, b), Some(7500));
        assert_eq!(cpu_usage(b, a), None);
        assert_eq!(cpu_usage(a, a), None);
        assert!(parse_cpu("cpu x 0 0 0").is_none());
    }
    #[test]
    fn memory_parse_is_bounded_and_validated() {
        assert_eq!(
            parse_memory("MemTotal: 100 kB\nMemAvailable: 45 kB\n"),
            Some((102400, 46080))
        );
        assert!(parse_memory("MemTotal: 100 kB\nMemAvailable: 101 kB\n").is_none());
        assert!(parse_memory("MemTotal: 100 kB\n").is_none());
        assert!(parse_memory("MemTotal: 100 kB\nMemTotal: 100 kB\nMemAvailable: 45 kB").is_none());
        assert!(
            HealthMetrics {
                cpu_basis_points: Some(10001),
                memory_total_bytes: 100,
                memory_available_bytes: 1,
                task_creations_per_second: None
            }
            .validate()
            .is_err()
        );
    }
    #[test]
    fn task_rate_is_interval_normalized_and_rejects_bad_counters() {
        assert_eq!(parse_tasks("cpu 1 2 3 4\nprocesses 123\n"), Some(123));
        assert!(parse_tasks("processes 1\nprocesses 2").is_none());
        assert_eq!(task_rate(100, 120, 2000), Some(10));
        assert_eq!(task_rate(120, 100, 2000), None);
        assert_eq!(task_rate(100, 120, 0), None);
        assert_eq!(task_rate(100, 120, 61000), None);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn kernel_task_counter_observes_benign_child_processes() {
        let (_, _, _, before) = read_os().unwrap();
        for _ in 0..8 {
            assert!(
                std::process::Command::new("/bin/true")
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let (_, _, _, after) = read_os().unwrap();
        assert!(after.unwrap().saturating_sub(before.unwrap()) >= 8);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn samples_real_os_without_fabricating_first_cpu() {
        let mut s = SystemSampler::default();
        let first = s.sample().expect("Linux aggregate counters");
        assert!(first.cpu_basis_points.is_none());
        assert!(first.task_creations_per_second.is_none());
        assert!(
            first.memory_total_bytes > 0
                && first.memory_available_bytes <= first.memory_total_bytes
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
        let next = s.sample().unwrap();
        assert!(next.cpu_basis_points.is_some());
        assert!(next.task_creations_per_second.is_some());
    }
}
