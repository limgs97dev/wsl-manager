use std::ptr::null_mut;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
};

use crate::models::{ResourceSample, WslDistroState};
use crate::settings::SettingsService;
use crate::win32_util::{from_wide_slice, now_hms, to_wide};
use crate::wsl_cli::WslCliService;

const RUN_REG_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE_NAME: &str = "WSLManager";
const THRESHOLD_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct AutomationService {
    wsl_cli: WslCliService,
    settings: SettingsService,
    last_threshold_cleanup: Arc<Mutex<Option<Instant>>>,
    last_periodic_cleanup: Arc<Mutex<Instant>>,
    cleanup_busy: Arc<Mutex<bool>>,
    logs: Arc<Mutex<Vec<String>>>,
}

impl AutomationService {
    pub fn new(wsl_cli: WslCliService, settings: SettingsService) -> Self {
        Self {
            wsl_cli,
            settings,
            last_threshold_cleanup: Arc::new(Mutex::new(None)),
            last_periodic_cleanup: Arc::new(Mutex::new(Instant::now())),
            cleanup_busy: Arc::new(Mutex::new(false)),
            logs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn logs_snapshot(&self) -> Vec<String> {
        self.logs.lock().unwrap().clone()
    }

    fn push_log(&self, msg: String) {
        let mut guard = self.logs.lock().unwrap();
        guard.insert(0, format!("[{}] {}", now_hms(), msg));
        if guard.len() > 100 {
            guard.truncate(100);
        }
    }

    pub fn is_run_at_startup_registered(&self) -> bool {
        self.get_run_at_startup_value().is_some()
    }

    pub fn get_run_at_startup_value(&self) -> Option<String> {
        let path_w = to_wide(RUN_REG_PATH);
        let name_w = to_wide(RUN_VALUE_NAME);
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, path_w.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
                return None;
            }
            let mut reg_type = 0u32;
            let mut buf = [0u16; 1024];
            let mut size = (buf.len() * 2) as u32;
            let ok = RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                null_mut(),
                &mut reg_type,
                buf.as_mut_ptr() as *mut u8,
                &mut size,
            ) == ERROR_SUCCESS
                && reg_type == REG_SZ
                && size > 2;
            RegCloseKey(hkey);
            if ok {
                let s = from_wide_slice(&buf);
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
            None
        }
    }

    pub fn set_run_at_startup(&self, enable: bool, start_minimized: bool) -> (bool, String) {
        let path_w = to_wide(RUN_REG_PATH);
        let name_w = to_wide(RUN_VALUE_NAME);
        unsafe {
            let mut hkey: HKEY = null_mut();
            let rc = RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path_w.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null_mut(),
                &mut hkey,
                null_mut(),
            );
            if rc != ERROR_SUCCESS {
                return (false, "시작프로그램 레지스트리 키를 열 수 없습니다.".to_string());
            }

            let res = if enable {
                let exe = std::env::current_exe()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                if exe.is_empty() {
                    (false, "실행 파일 경로를 확인할 수 없습니다.".to_string())
                } else {
                    let cmd_str = if start_minimized {
                        format!("\"{}\" --minimized", exe)
                    } else {
                        format!("\"{}\"", exe)
                    };
                    let val = to_wide(&cmd_str);
                    let set_rc = RegSetValueExW(
                        hkey,
                        name_w.as_ptr(),
                        0,
                        REG_SZ,
                        val.as_ptr() as *const u8,
                        (val.len() * 2) as u32,
                    );
                    if set_rc == ERROR_SUCCESS {
                        let mode_str = if start_minimized { "트레이 최소화" } else { "창 표시" };
                        (true, format!("Windows 시작 시 자동 실행({})을 등록했습니다.", mode_str))
                    } else {
                        (false, "시작프로그램 등록에 실패했습니다.".to_string())
                    }
                }
            } else {
                let _ = RegDeleteValueW(hkey, name_w.as_ptr());
                (true, "Windows 시작 시 자동 실행 등록을 해제했습니다.".to_string())
            };

            RegCloseKey(hkey);
            res
        }
    }

    pub fn ensure_auto_start_distros(&self, reason: &str) -> Vec<String> {
        let targets = self.settings.current().auto_start_distros;
        if targets.is_empty() {
            return Vec::new();
        }
        let distros = self.wsl_cli.get_distros(false);
        let mut results = Vec::new();
        for target in targets {
            if let Some(found) = distros.iter().find(|d| d.name.eq_ignore_ascii_case(&target)) {
                if found.state == WslDistroState::Stopped {
                    let (ok, msg) = self.wsl_cli.start_background(&found.name);
                    let line = format!("({}) 자동 기동 {}: {}", reason, if ok { "성공" } else { "실패" }, msg);
                    self.push_log(line.clone());
                    results.push(line);
                }
            }
        }
        results
    }

    pub fn check_auto_cache_cleanup(&self, sample: ResourceSample) -> Option<String> {
        let s = self.settings.current();
        if !s.auto_cache_cleanup_enabled || !sample.is_vmmem_running {
            return None;
        }

        let now = Instant::now();
        let mem_pct = sample.memory_usage_percent();
        let threshold_hit = mem_pct >= s.memory_threshold_percent as f64
            && self
                .last_threshold_cleanup
                .lock()
                .unwrap()
                .map(|prev| now.duration_since(prev) >= THRESHOLD_COOLDOWN)
                .unwrap_or(true);

        let periodic_hit = s.cleanup_interval_minutes > 0
            && now.duration_since(*self.last_periodic_cleanup.lock().unwrap())
                >= Duration::from_secs(s.cleanup_interval_minutes as u64 * 60);

        if !threshold_hit && !periodic_hit {
            return None;
        }

        {
            let mut busy = self.cleanup_busy.lock().unwrap();
            if *busy {
                return None;
            }
            *busy = true;
        }

        if threshold_hit {
            *self.last_threshold_cleanup.lock().unwrap() = Some(now);
        }
        if periodic_hit {
            *self.last_periodic_cleanup.lock().unwrap() = now;
        }

        let reason = if threshold_hit {
            format!("메모리 임계치 초과 ({:.1}% >= {}%)", mem_pct, s.memory_threshold_percent)
        } else {
            format!("정기 정리 주기 ({}분)", s.cleanup_interval_minutes)
        };

        let (_, total, msg) = self.wsl_cli.drop_cache_all_running();
        *self.cleanup_busy.lock().unwrap() = false;

        if total > 0 {
            let line = format!("자동 캐시 정리 ({}): {}", reason, msg);
            self.push_log(line.clone());
            Some(line)
        } else {
            None
        }
    }
}
