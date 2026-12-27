use std::fs;
use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
};

use crate::elevation::run_elevated_batch;
use crate::models::format_bytes;
use crate::remote_access::RemoteAccessService;
use crate::settings::SettingsService;
use crate::win32_util::get_drive_free_and_total;
use crate::wsl_cli::WslCliService;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[link(name = "user32")]
extern "system" {
    fn LockWorkStation() -> i32;
}

// ==================== WEB FILE EXPLORER ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRootItem {
    pub label: String,
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub size_display: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileListPayload {
    pub current_path: String,
    pub parent_path: String,
    pub entries: Vec<WebFileEntry>,
}

pub fn list_file_roots(wsl_cli: &WslCliService) -> Vec<FileRootItem> {
    let mut roots = Vec::new();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\Default".to_string());
    let home = PathBuf::from(&user_profile);
    if home.exists() {
        roots.push(FileRootItem {
            label: "홈 폴더".to_string(),
            path: user_profile.clone(),
            kind: "folder".to_string(),
        });
    }
    let dl = home.join("Downloads");
    if dl.exists() {
        roots.push(FileRootItem {
            label: "다운로드".to_string(),
            path: dl.to_string_lossy().to_string(),
            kind: "folder".to_string(),
        });
    }
    let desk = home.join("Desktop");
    if desk.exists() {
        roots.push(FileRootItem {
            label: "바탕화면".to_string(),
            path: desk.to_string_lossy().to_string(),
            kind: "folder".to_string(),
        });
    }

    // Windows drives A..Z
    for ch in b'C'..=b'Z' {
        let drv = format!("{}:\\", ch as char);
        if Path::new(&drv).exists() {
            roots.push(FileRootItem {
                label: format!("{} 드라이브", &drv[..2]),
                path: drv,
                kind: "drive".to_string(),
            });
        }
    }

    // WSL distros UNC roots (\\wsl.localhost\<distro>)
    for d in wsl_cli.get_distros(false) {
        let unc = format!(r"\\wsl.localhost\{}", d.name);
        roots.push(FileRootItem {
            label: format!("WSL · {}", d.name),
            path: unc,
            kind: "wsl".to_string(),
        });
    }
    roots
}

pub fn list_directory_entries(path_raw: &str) -> Result<FileListPayload, String> {
    let target = if path_raw.trim().is_empty() {
        std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\".to_string())
    } else {
        path_raw.trim().to_string()
    };
    let path = Path::new(&target);
    let read_dir = fs::read_dir(path).map_err(|e| format!("폴더 열기 실패 ({}): {}", target, e))?;

    let mut entries = Vec::new();
    for item in read_dir.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        let full = item.path().to_string_lossy().to_string();
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| format_epoch_kst(d.as_secs()))
            .unwrap_or_else(|| "-".to_string());

        entries.push(WebFileEntry {
            name,
            path: full,
            is_dir,
            size,
            size_display: if is_dir { "-".to_string() } else { format_bytes(size) },
            modified,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    let parent_path = path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .filter(|p| !p.is_empty() && p != r"\\wsl.localhost")
        .unwrap_or_default();

    Ok(FileListPayload {
        current_path: target,
        parent_path,
        entries,
    })
}

pub fn create_directory_safe(dir_path: &str, name: &str) -> Result<String, String> {
    let clean_name = sanitize_filename(name)?;
    let full = Path::new(dir_path.trim()).join(&clean_name);
    fs::create_dir(&full).map_err(|e| format!("폴더 생성 실패: {}", e))?;
    Ok(format!("폴더 생성 완료: {}", full.to_string_lossy()))
}

pub fn delete_path_safe(target_path: &str) -> Result<String, String> {
    let t = target_path.trim();
    if t.len() <= 3 || t.ends_with(":\\") || t.eq_ignore_ascii_case(r"\\wsl.localhost") {
        return Err("루트 드라이브나 시스템 최상위 경로는 삭제할 수 없습니다.".to_string());
    }
    let p = Path::new(t);
    let meta = fs::metadata(p).map_err(|e| format!("대상 확인 실패: {}", e))?;
    if meta.is_dir() {
        fs::remove_dir(p)
            .map_err(|e| format!("폴더 삭제 실패 (비어 있는 폴더만 안전하게 삭제됩니다): {}", e))?;
    } else {
        fs::remove_file(p).map_err(|e| format!("파일 삭제 실패: {}", e))?;
    }
    Ok(format!("삭제 완료: {}", t))
}

pub fn sanitize_filename(name: &str) -> Result<String, String> {
    let base = Path::new(name.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if base.is_empty() || base == "." || base == ".." || base.contains(['\\', '/', ':', '*', '?', '"', '<', '>', '|']) {
        return Err("올바르지 않은 파일/폴더 이름입니다.".to_string());
    }
    Ok(base)
}

// ==================== POWER, KEEP-AWAKE & WAKE-ON-LAN ====================

pub fn set_keep_awake(enable: bool) {
    unsafe {
        if enable {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        } else {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}

pub fn execute_power_action(action: &str) -> (bool, String) {
    match action {
        "lock" => {
            let ok = unsafe { LockWorkStation() } != 0;
            (ok, if ok { "PC 화면을 잠갔습니다.".to_string() } else { "화면 잠금 실패".to_string() })
        }
        "reboot" => {
            let ok = Command::new("shutdown.exe")
                .args(["/r", "/t", "5", "/c", "WSL Manager 원격 재부팅"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok();
            (ok, if ok { "5초 후 PC를 재부팅합니다.".to_string() } else { "재부팅 명령 실패".to_string() })
        }
        "shutdown" => {
            let ok = Command::new("shutdown.exe")
                .args(["/s", "/t", "5", "/c", "WSL Manager 원격 종료"])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok();
            (ok, if ok { "5초 후 PC를 종료합니다.".to_string() } else { "종료 명령 실패".to_string() })
        }
        "cancel_shutdown" => {
            let ok = Command::new("shutdown.exe")
                .args(["/a"])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            (ok, if ok { "예약된 종료/재부팅을 취소했습니다.".to_string() } else { "취소할 예약 종료가 없습니다.".to_string() })
        }
        _ => (false, "알 수 없는 전원 명령입니다.".to_string()),
    }
}

pub fn send_wol_magic_packet(mac_raw: &str) -> Result<String, String> {
    let hex_only: String = mac_raw
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_only.len() != 12 {
        return Err("올바른 MAC 주소(예: AA:BB:CC:DD:EE:FF)가 아닙니다.".to_string());
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16)
            .map_err(|_| "MAC 주소 파싱 실패".to_string())?;
    }

    let mut packet = [0u8; 102];
    packet[..6].fill(0xFF);
    for i in 0..16 {
        packet[6 + i * 6..6 + (i + 1) * 6].copy_from_slice(&mac);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("UDP 소켓 오류: {}", e))?;
    sock.set_broadcast(true).map_err(|e| format!("브로드캐스트 설정 오류: {}", e))?;
    let _ = sock.send_to(&packet, "255.255.255.255:9");
    let _ = sock.send_to(&packet, "255.255.255.255:7");

    let pretty = format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    Ok(format!("Wake-on-LAN 매직 패킷 전송 완료 ({})", pretty))
}

pub fn detect_primary_mac() -> String {
    let Ok(out) = Command::new("getmac.exe")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let first = line.split(',').next().unwrap_or("").trim().trim_matches('"');
        if first.len() == 17 && first.contains('-') && !first.starts_with("00-00") {
            return first.replace('-', ":");
        }
    }
    String::new()
}

// ==================== WEBHOOK ALERTS & SCHEDULED BACKUP & SSH RECOVERY ====================

pub fn send_webhook_alert(webhook_url: &str, title: &str, message: &str) -> (bool, String) {
    let url = webhook_url.trim();
    if url.is_empty() {
        return (false, "웹훅 URL이 비어 있습니다.".to_string());
    }
    let full_text = format!("[WSL Manager · {}]\n{}", title, message);
    let payload = if url.contains("api.telegram.org") {
        serde_json::json!({ "text": full_text }).to_string()
    } else {
        // Discord / Slack / generic JSON webhook compatible
        serde_json::json!({ "content": full_text, "text": full_text }).to_string()
    };

    match Command::new("curl.exe")
        .args(["-sS", "-m", "8", "-H", "Content-Type: application/json", "-d", &payload, url])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => (true, "웹훅 알림을 전송했습니다.".to_string()),
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (false, format!("웹훅 전송 실패: {}", err))
        }
        Err(e) => (false, format!("curl.exe 실행 실패: {}", e)),
    }
}

pub fn start_maintenance_watcher<F>(
    settings: SettingsService,
    wsl_cli: WslCliService,
    remote_access: RemoteAccessService,
    stop_flag: Arc<AtomicBool>,
    on_event: F,
) where
    F: Fn(String, String) + Send + 'static,
{
    std::thread::spawn(move || {
        // Initial boot recovery: keep-awake + SSH auto-recovery
        let init_s = settings.current();
        if init_s.keep_awake_enabled {
            set_keep_awake(true);
        }
        if init_s.ssh_host_auto_sync && !init_s.ssh_host_distro.trim().is_empty() {
            std::thread::sleep(Duration::from_secs(3));
            let _ = recover_wsl_sshd_silently(&wsl_cli, &remote_access, &init_s.ssh_host_distro, init_s.ssh_host_port);
        }

        let mut last_disk_alert: Option<SystemTime> = None;
        let mut last_backup_check: Option<SystemTime> = None;

        while !stop_flag.load(Ordering::Relaxed) {
            let s = settings.current();
            set_keep_awake(s.keep_awake_enabled);

            // 1. Low-disk space warning (C: drive, 6h cooldown)
            if s.low_disk_warn_gb > 0 {
                let due = last_disk_alert
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .map(|d| d >= Duration::from_secs(6 * 3600))
                    .unwrap_or(true);
                if due {
                    if let Some((free_b, _)) = get_drive_free_and_total("C:\\") {
                        let free_gb = free_b as f64 / (1024.0 * 1024.0 * 1024.0);
                        if free_gb < s.low_disk_warn_gb as f64 {
                            last_disk_alert = Some(SystemTime::now());
                            let msg = format!(
                                "C: 드라이브 여유 공간이 {:.1} GB로 임계치({} GB) 미만입니다. VHDX 압축 또는 Docker 정리를 권장합니다.",
                                free_gb, s.low_disk_warn_gb
                            );
                            on_event("디스크 공간 부족 경고".to_string(), msg.clone());
                            if !s.webhook_url.trim().is_empty() {
                                let _ = send_webhook_alert(&s.webhook_url, "디스크 경고", &msg);
                            }
                        }
                    }
                }
            }

            // 2. Scheduled Auto-Backup (checked every 15 minutes)
            let b_due = last_backup_check
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map(|d| d >= Duration::from_secs(900))
                .unwrap_or(true);
            if b_due && s.auto_backup_enabled && !s.auto_backup_distro.trim().is_empty() && !s.auto_backup_dir.trim().is_empty() {
                last_backup_check = Some(SystemTime::now());
                if let Some(msg) = run_scheduled_backup_if_due(&wsl_cli, &s) {
                    on_event("예약 WSL 자동 백업".to_string(), msg.clone());
                    if !s.webhook_url.trim().is_empty() {
                        let _ = send_webhook_alert(&s.webhook_url, "자동 백업 완료", &msg);
                    }
                }
            }

            // Sleep 60 seconds in 1s chunks
            for _ in 0..60 {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        set_keep_awake(false);
    });
}

fn recover_wsl_sshd_silently(
    wsl_cli: &WslCliService,
    remote_access: &RemoteAccessService,
    distro: &str,
    port: u16,
) -> bool {
    let st = remote_access.inspect_status(distro, port);
    if !st.wsl_sshd_installed {
        return false;
    }
    if !st.wsl_sshd_running {
        let _ = wsl_cli.run_distro_command(
            distro,
            "mkdir -p /run/sshd && (systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || service ssh start 2>/dev/null || /usr/sbin/sshd)",
            true,
        );
    }
    true
}

fn run_scheduled_backup_if_due(
    wsl_cli: &WslCliService,
    s: &crate::models::AppSettings,
) -> Option<String> {
    let dir = Path::new(s.auto_backup_dir.trim());
    let _ = fs::create_dir_all(dir);
    let prefix = format!("{}_auto_", s.auto_backup_distro.trim());

    let mut existing: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with(&prefix) && name.ends_with(".tar") {
                let mt = e.metadata().ok()?.modified().ok()?;
                Some((mt, e.path()))
            } else {
                None
            }
        })
        .collect();
    existing.sort_by(|a, b| b.0.cmp(&a.0));

    let interval_secs = (s.auto_backup_interval_hours.max(1) as u64) * 3600;
    if let Some((newest, _)) = existing.first() {
        if let Ok(elapsed) = SystemTime::now().duration_since(*newest) {
            if elapsed < Duration::from_secs(interval_secs) {
                return None;
            }
        }
    }

    let stamp = format_epoch_kst_compact(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    );
    let out_path = dir.join(format!("{}{}.tar", prefix, stamp));
    let out_str = out_path.to_string_lossy().to_string();
    let (ok, msg) = wsl_cli.export_distro(&s.auto_backup_distro, &out_str);
    if !ok {
        return Some(format!("예약 백업 실패: {}", msg));
    }

    // Prune older backups beyond keep_count
    let keep = s.auto_backup_keep_count.max(1) as usize;
    if existing.len() + 1 > keep {
        for (_, old_path) in existing.into_iter().skip(keep - 1) {
            let _ = fs::remove_file(old_path);
        }
    }
    Some(format!("{} (최근 {}개 보관)", msg, keep))
}

// ==================== USB PASSTHROUGH (usbipd-win) ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbDeviceInfo {
    pub busid: String,
    pub vid_pid: String,
    pub device: String,
    pub state: String,
}

pub fn list_usb_devices() -> Result<Vec<UsbDeviceInfo>, String> {
    let out = Command::new("usbipd.exe")
        .arg("list")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|_| "usbipd-win이 설치되어 있지 않습니다. [usbipd 설치] 버튼으로 설치하세요.".to_string())?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if err.is_empty() { "usbipd list 실행 실패".to_string() } else { err });
    }

    let text = String::from_utf8_lossy(&out.stdout);
    let mut devices = Vec::new();
    let mut in_connected = false;

    for line in text.lines() {
        let t = line.trim();
        if t.eq_ignore_ascii_case("Connected:") {
            in_connected = true;
            continue;
        }
        if t.eq_ignore_ascii_case("Persisted:") {
            break;
        }
        if !in_connected || t.is_empty() || t.starts_with("BUSID") {
            continue;
        }
        // Columns are separated by 2+ spaces: BUSID   VID:PID   DEVICE   STATE
        let parts: Vec<&str> = split_by_multi_space(t);
        if parts.len() >= 4 {
            devices.push(UsbDeviceInfo {
                busid: parts[0].to_string(),
                vid_pid: parts[1].to_string(),
                device: parts[2].to_string(),
                state: parts[3..].join(" "),
            });
        }
    }
    Ok(devices)
}

pub fn usb_device_action(action: &str, busid: &str) -> (bool, String) {
    match action {
        "install" => {
            let cmd = "winget install --id dorssel.usbipd-win -e --accept-package-agreements --accept-source-agreements & echo. & pause";
            let ok = Command::new("wt.exe")
                .args(["-w", "0", "new-tab", "cmd.exe", "/c", cmd])
                .spawn()
                .or_else(|_| Command::new("cmd.exe").args(["/c", "start", "cmd.exe", "/k", "winget install --id dorssel.usbipd-win -e"]).spawn())
                .is_ok();
            (ok, "usbipd-win 설치 창을 열었습니다. 설치 완료 후 새로고침하세요.".to_string())
        }
        "attach" => {
            let b = busid.trim();
            if b.is_empty() {
                return (false, "연결할 USB BUSID를 선택하세요.".to_string());
            }
            // Bind requires admin (UAC), then attach to WSL
            let cmds = vec![format!("usbipd bind --busid {} >nul 2>&1 & verify >nul", b)];
            let elev = run_elevated_batch(&cmds);
            if elev.user_cancelled {
                return (false, "UAC가 취소되어 USB 바인딩을 중단했습니다.".to_string());
            }
            match Command::new("usbipd.exe")
                .args(["attach", "--wsl", "--busid", b])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) if out.status.success() => (true, format!("USB 장치 ({})를 WSL에 연결했습니다.", b)),
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    let msg = if err.is_empty() { String::from_utf8_lossy(&out.stdout).trim().to_string() } else { err };
                    (false, format!("USB 연결 실패: {}", msg))
                }
                Err(e) => (false, format!("usbipd 실행 오류: {}", e)),
            }
        }
        "detach" => {
            let b = busid.trim();
            match Command::new("usbipd.exe")
                .args(["detach", "--busid", b])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) if out.status.success() => (true, format!("USB 장치 ({})를 WSL에서 해제했습니다.", b)),
                Ok(out) => (false, format!("USB 해제 실패: {}", String::from_utf8_lossy(&out.stderr).trim())),
                Err(e) => (false, format!("usbipd 실행 오류: {}", e)),
            }
        }
        _ => (false, "알 수 없는 USB 명령입니다.".to_string()),
    }
}

fn split_by_multi_space(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' && i + 1 < bytes.len() && bytes[i + 1] == b' ' {
            let seg = line[start..i].trim();
            if !seg.is_empty() {
                out.push(seg);
            }
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn format_epoch_kst(secs: u64) -> String {
    let kst = secs + 9 * 3600;
    let days = (kst / 86400) as i64;
    let rem = kst % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, hh, mm)
}

fn format_epoch_kst_compact(secs: u64) -> String {
    let kst = secs + 9 * 3600;
    let days = (kst / 86400) as i64;
    let rem = kst % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}{:02}{:02}_{:02}{:02}", y, m, d, hh, mm)
}

fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}
