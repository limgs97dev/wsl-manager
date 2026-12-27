use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::models::ResourceSample;
use crate::win32_util::logical_cpu_count;
use crate::wsl_config::WslConfigService;

pub const MAX_HISTORY: usize = 60;

const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct SystemProcessInformation {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: u32,
        system_information: *mut core::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Copy)]
struct VmmemSnapshot {
    pid: usize,
    cpu_100ns: u64,
    working_set_bytes: usize,
    private_bytes: usize,
}

/// Queries vmmemWSL / vmmem metrics via NtQuerySystemInformation(SystemProcessInformation).
/// Works cleanly as a standard non-admin user (unlike OpenProcess which fails with ACCESS_DENIED on SYSTEM/vmmemWSL).
fn query_vmmem_snapshot() -> Option<VmmemSnapshot> {
    let mut buf_size: usize = 512 * 1024;
    let mut buffer: Vec<u8>;

    loop {
        buffer = vec![0u8; buf_size];
        let mut return_len: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buffer.as_mut_ptr() as *mut _,
                buf_size as u32,
                &mut return_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            buf_size = (return_len as usize).max(buf_size * 2) + 64 * 1024;
            if buf_size > 32 * 1024 * 1024 {
                return None;
            }
            continue;
        }

        if status < 0 {
            return None;
        }
        break;
    }

    let mut offset: usize = 0;
    let mut fallback_vmmem: Option<VmmemSnapshot> = None;

    while offset + std::mem::size_of::<SystemProcessInformation>() <= buffer.len() {
        let info = unsafe { &*(buffer.as_ptr().add(offset) as *const SystemProcessInformation) };

        if !info.image_name.buffer.is_null() && info.image_name.length > 0 {
            let char_len = (info.image_name.length / 2) as usize;
            let name_slice = unsafe { std::slice::from_raw_parts(info.image_name.buffer, char_len) };
            let name = String::from_utf16_lossy(name_slice);

            let is_vmmem_wsl = name.eq_ignore_ascii_case("vmmemWSL")
                || name.eq_ignore_ascii_case("vmmemWSL.exe");
            let is_vmmem = name.eq_ignore_ascii_case("vmmem")
                || name.eq_ignore_ascii_case("vmmem.exe");

            if is_vmmem_wsl || is_vmmem {
                let kernel = info.kernel_time.max(0) as u64;
                let user = info.user_time.max(0) as u64;
                let snap = VmmemSnapshot {
                    pid: info.unique_process_id,
                    cpu_100ns: kernel.saturating_add(user),
                    working_set_bytes: info.working_set_size,
                    private_bytes: if info.private_page_count > 0 {
                        info.private_page_count
                    } else {
                        info.pagefile_usage
                    },
                };
                if is_vmmem_wsl {
                    return Some(snap);
                }
                fallback_vmmem = Some(snap);
            }
        }

        if info.next_entry_offset == 0 {
            break;
        }
        offset = offset.saturating_add(info.next_entry_offset as usize);
    }

    fallback_vmmem
}

#[derive(Clone)]
pub struct ResourceMonitor {
    wsl_config: WslConfigService,
    history: Arc<Mutex<VecDeque<ResourceSample>>>,
    latest: Arc<Mutex<ResourceSample>>,
    memory_limit_mb: Arc<Mutex<f64>>,
    dashboard_active: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
}

impl ResourceMonitor {
    pub fn new(wsl_config: WslConfigService) -> Self {
        let limit = wsl_config.configured_memory_limit_mb();
        let mut hist = VecDeque::with_capacity(MAX_HISTORY);
        for _ in 0..MAX_HISTORY {
            hist.push_back(ResourceSample {
                cpu_percent: 0.0,
                memory_used_mb: 0.0,
                memory_limit_mb: limit,
                is_vmmem_running: false,
            });
        }
        Self {
            wsl_config,
            history: Arc::new(Mutex::new(hist)),
            latest: Arc::new(Mutex::new(ResourceSample {
                memory_limit_mb: limit,
                ..Default::default()
            })),
            memory_limit_mb: Arc::new(Mutex::new(limit)),
            dashboard_active: Arc::new(AtomicBool::new(true)),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn refresh_memory_limit(&self) {
        let limit = self.wsl_config.configured_memory_limit_mb();
        *self.memory_limit_mb.lock().unwrap() = limit;
    }

    pub fn set_dashboard_active(&self, active: bool) {
        self.dashboard_active.store(active, Ordering::Relaxed);
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    pub fn latest(&self) -> ResourceSample {
        *self.latest.lock().unwrap()
    }

    pub fn history_snapshot(&self) -> Vec<ResourceSample> {
        self.history.lock().unwrap().iter().copied().collect()
    }

    pub fn start_thread<F>(&self, on_sample: F)
    where
        F: Fn(ResourceSample) + Send + 'static,
    {
        let this = self.clone();
        std::thread::spawn(move || {
            let mut last_pid: Option<usize> = None;
            let mut last_cpu_100ns: u64 = 0;
            let mut last_instant: Option<Instant> = None;
            let num_cpus = logical_cpu_count() as f64;

            while !this.stop_flag.load(Ordering::Relaxed) {
                let limit_mb = *this.memory_limit_mb.lock().unwrap();
                let sample = collect_vmmem_sample(
                    limit_mb,
                    num_cpus,
                    &mut last_pid,
                    &mut last_cpu_100ns,
                    &mut last_instant,
                );

                *this.latest.lock().unwrap() = sample;
                {
                    let mut h = this.history.lock().unwrap();
                    if h.len() >= MAX_HISTORY {
                        h.pop_front();
                    }
                    h.push_back(sample);
                }

                on_sample(sample);

                let sleep_ms = if this.dashboard_active.load(Ordering::Relaxed) {
                    1000
                } else {
                    5000
                };
                let chunks = sleep_ms / 250;
                for _ in 0..chunks {
                    if this.stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    if sleep_ms > 1000 && this.dashboard_active.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });
    }
}

fn collect_vmmem_sample(
    limit_mb: f64,
    num_cpus: f64,
    last_pid: &mut Option<usize>,
    last_cpu_100ns: &mut u64,
    last_instant: &mut Option<Instant>,
) -> ResourceSample {
    let Some(snap) = query_vmmem_snapshot() else {
        *last_pid = None;
        *last_instant = None;
        return ResourceSample {
            cpu_percent: 0.0,
            memory_used_mb: 0.0,
            memory_limit_mb: limit_mb,
            is_vmmem_running: false,
        };
    };

    let mem_bytes = if snap.working_set_bytes > 0 {
        snap.working_set_bytes
    } else {
        snap.private_bytes
    };
    let mem_used_mb = mem_bytes as f64 / (1024.0 * 1024.0);

    let now = Instant::now();
    let mut cpu_percent = 0.0;
    if *last_pid == Some(snap.pid) {
        if let Some(prev_t) = *last_instant {
            let wall_ms = now.duration_since(prev_t).as_secs_f64() * 1000.0;
            if wall_ms > 50.0 {
                let cpu_ms = snap.cpu_100ns.saturating_sub(*last_cpu_100ns) as f64 / 10_000.0;
                cpu_percent = (cpu_ms / (wall_ms * num_cpus) * 100.0).clamp(0.0, 100.0);
            }
        }
    }

    *last_pid = Some(snap.pid);
    *last_cpu_100ns = snap.cpu_100ns;
    *last_instant = Some(now);

    ResourceSample {
        cpu_percent: (cpu_percent * 10.0).round() / 10.0,
        memory_used_mb: (mem_used_mb * 10.0).round() / 10.0,
        memory_limit_mb: (limit_mb * 10.0).round() / 10.0,
        is_vmmem_running: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_live_vmmem_query() {
        let cfg = WslConfigService::new();
        let limit = cfg.configured_memory_limit_mb();
        let cpus = logical_cpu_count() as f64;
        let mut last_pid = None;
        let mut last_cpu = 0;
        let mut last_t = None;

        let s1 = collect_vmmem_sample(limit, cpus, &mut last_pid, &mut last_cpu, &mut last_t);
        std::thread::sleep(Duration::from_millis(1000));
        let s2 = collect_vmmem_sample(limit, cpus, &mut last_pid, &mut last_cpu, &mut last_t);

        println!(
            "LIVE VMMEM SAMPLE 1: running={} cpu={:.1}% mem={:.1}/{:.1}MB ({:.1}%)",
            s1.is_vmmem_running, s1.cpu_percent, s1.memory_used_mb, s1.memory_limit_mb, s1.memory_usage_percent()
        );
        println!(
            "LIVE VMMEM SAMPLE 2: running={} cpu={:.1}% mem={:.1}/{:.1}MB ({:.1}%)",
            s2.is_vmmem_running, s2.cpu_percent, s2.memory_used_mb, s2.memory_limit_mb, s2.memory_usage_percent()
        );
        assert!(s2.memory_limit_mb > 0.0);
        if s2.is_vmmem_running {
            assert!(s2.memory_used_mb > 0.0, "vmmemWSL is running but memory_used_mb was 0!");
        }
    }
}
