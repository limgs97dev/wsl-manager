use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::ptr::null_mut;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    REG_SZ,
};

use crate::elevation::run_elevated_batch;
use crate::models::{format_bytes, DockerContainer, OnlineWslDistro, WslDistro, WslDistroState};
use crate::win32_util::{from_wide_slice, to_wide};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone)]
pub struct WslCliService {
    keepers: Arc<Mutex<HashMap<String, Child>>>,
}

impl WslCliService {
    pub fn new() -> Self {
        Self {
            keepers: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn get_distros(&self, include_details: bool) -> Vec<WslDistro> {
        let (ok, stdout, _) = run_wsl_utf16(&["-l", "-v"]);
        if !ok && stdout.trim().is_empty() {
            return Vec::new();
        }
        let mut distros = parse_distro_list(&stdout);

        let vhdx_map = get_vhdx_info_from_registry();
        let mut total_vhdx: u64 = 0;
        for d in &mut distros {
            if let Some((path, size)) = vhdx_map.get(&d.name.to_ascii_lowercase()) {
                d.vhdx_path = Some(path.clone());
                d.vhdx_size_bytes = *size;
                total_vhdx = total_vhdx.saturating_add(*size);
            }
        }

        if total_vhdx > 0 {
            for d in &mut distros {
                d.disk_share_percent = ((d.vhdx_size_bytes as f64 / total_vhdx as f64) * 100.0 * 10.0).round() / 10.0;
            }
        }

        if include_details {
            for d in &mut distros {
                if d.is_running() {
                    if let Some(ip) = self.get_distro_ip(&d.name) {
                        d.internal_ip = ip;
                    }
                    let (used, total) = self.get_distro_disk_usage(&d.name);
                    if used > 0 {
                        d.linux_used_bytes = used;
                        d.linux_total_bytes = total;
                    }
                }
            }
        }

        distros
    }

    pub fn get_distro_ip(&self, distro: &str) -> Option<String> {
        let (ok, stdout, _) = run_wsl_utf8(&["-d", distro, "--", "hostname", "-I"]);
        if !ok {
            return None;
        }
        for tok in stdout.split_whitespace() {
            if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                if !ip.is_loopback() {
                    return Some(ip.to_string());
                }
            }
        }
        None
    }

    pub fn get_distro_disk_usage(&self, distro: &str) -> (u64, u64) {
        let (ok, stdout, _) = run_wsl_utf8(&["-d", distro, "--", "df", "-B1", "/"]);
        if !ok {
            return (0, 0);
        }
        for line in stdout.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 6 {
                if let (Ok(total), Ok(used)) = (cols[1].parse::<u64>(), cols[2].parse::<u64>()) {
                    return (used, total);
                }
            }
        }
        (0, 0)
    }

    pub fn get_listening_tcp_ports(&self, distro: &str) -> Vec<u16> {
        let (ok, stdout, _) = run_wsl_utf8(&["-d", distro, "-u", "root", "ss", "-tlnH"]);
        if !ok {
            return Vec::new();
        }
        let mut ports = BTreeSet::new();
        for line in stdout.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 {
                continue;
            }
            let local = cols[3];
            if let Some((_, port_str)) = local.rsplit_once(':') {
                if let Ok(p) = port_str.parse::<u16>() {
                    if p > 0 {
                        ports.insert(p);
                    }
                }
            }
        }
        ports.into_iter().collect()
    }

    pub fn start_background(&self, distro: &str) -> (bool, String) {
        if distro.trim().is_empty() {
            return (false, "배포판 이름이 비어 있습니다.".to_string());
        }

        let (ok, _, _) = run_wsl_utf8(&["-d", distro, "--exec", "dbus-launch", "true"]);
        if ok {
            std::thread::sleep(std::time::Duration::from_millis(450));
            let check = self.get_distros(false);
            if check.iter().any(|d| d.name.eq_ignore_ascii_case(distro) && d.is_running()) {
                return (true, format!("{} 배포판을 백그라운드로 시작했습니다.", distro));
            }
        }

        // Fallback: hidden lightweight sleep keeper
        self.kill_keeper(distro);
        let child = Command::new("wsl.exe")
            .args(["-d", distro, "--", "sh", "-c", "while true; do sleep 3600; done"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();

        match child {
            Ok(c) => {
                self.keepers
                    .lock()
                    .unwrap()
                    .insert(distro.to_ascii_lowercase(), c);
                std::thread::sleep(std::time::Duration::from_millis(700));
                let check = self.get_distros(false);
                if check.iter().any(|d| d.name.eq_ignore_ascii_case(distro) && d.is_running()) {
                    (true, format!("{} 배포판을 백그라운드 유지 모드로 시작했습니다.", distro))
                } else {
                    (false, format!("{} 배포판이 실행 상태로 전환되지 않았습니다.", distro))
                }
            }
            Err(e) => (false, format!("{} 시작 오류: {}", distro, e)),
        }
    }

    pub fn terminate_distro(&self, distro: &str) -> (bool, String) {
        self.kill_keeper(distro);
        let (ok, stdout, stderr) = run_wsl_utf16(&["--terminate", distro]);
        if ok {
            (true, format!("{} 배포판을 종료했습니다.", distro))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { format!("{} 종료 실패", distro) } else { err })
        }
    }

    pub fn shutdown_all(&self) -> (bool, String) {
        self.kill_all_keepers();
        let (ok, stdout, stderr) = run_wsl_utf16(&["--shutdown"]);
        if ok {
            (true, "모든 WSL 인스턴스를 종료했습니다.".to_string())
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { "전체 WSL 종료 실패".to_string() } else { err })
        }
    }

    pub fn drop_cache(&self, distro: &str) -> (bool, String) {
        let (ok, stdout, stderr) = run_wsl_utf8(&[
            "-d",
            distro,
            "-u",
            "root",
            "sh",
            "-c",
            "sync; echo 3 > /proc/sys/vm/drop_caches",
        ]);
        if ok {
            (true, format!("{} 페이지 캐시를 해제했습니다.", distro))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { format!("{} 캐시 정리 실패", distro) } else { err })
        }
    }

    pub fn drop_cache_all_running(&self) -> (usize, usize, String) {
        let distros = self.get_distros(false);
        let running: Vec<String> = distros
            .into_iter()
            .filter(|d| d.is_running())
            .map(|d| d.name)
            .collect();
        if running.is_empty() {
            return (0, 0, "실행 중인 WSL 배포판이 없습니다.".to_string());
        }
        let mut ok_count = 0usize;
        for name in &running {
            if self.drop_cache(name).0 {
                ok_count += 1;
            }
        }
        (
            ok_count,
            running.len(),
            format!(
                "실행 중인 배포판 {}개 중 {}개의 페이지 캐시를 정리했습니다.",
                running.len(),
                ok_count
            ),
        )
    }

    pub fn export_distro(&self, distro: &str, output_path: &str) -> (bool, String) {
        if distro.trim().is_empty() || output_path.trim().is_empty() {
            return (false, "배포판과 출력 경로를 모두 지정하세요.".to_string());
        }
        if let Some(parent) = PathBuf::from(output_path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let (ok, stdout, stderr) = run_wsl_utf16(&["--export", distro, output_path]);
        if ok {
            (true, format!("{} 백업 완료: {}", distro, output_path))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { "백업(--export) 실패".to_string() } else { err })
        }
    }

    pub fn import_distro(&self, distro_name: &str, install_loc: &str, tar_path: &str) -> (bool, String) {
        if distro_name.trim().is_empty() || install_loc.trim().is_empty() || tar_path.trim().is_empty() {
            return (false, "배포판 이름, 설치 폴더, .tar 경로를 모두 입력하세요.".to_string());
        }
        let _ = fs::create_dir_all(install_loc);
        let (ok, stdout, stderr) = run_wsl_utf16(&["--import", distro_name, install_loc, tar_path]);
        if ok {
            (true, format!("{} 복원 완료 ({})", distro_name, install_loc))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { "복원(--import) 실패".to_string() } else { err })
        }
    }

    pub fn get_online_distros(&self) -> Vec<OnlineWslDistro> {
        let (_, stdout, _) = run_wsl_utf16(&["--list", "--online"]);
        parse_online_distros(&stdout)
    }

    pub fn install_distro(
        &self,
        online_name: &str,
        custom_name: Option<&str>,
        install_location: Option<&str>,
    ) -> (bool, String, String) {
        let effective = custom_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(online_name.trim())
            .to_string();

        let mut args: Vec<String> = vec![
            "--install".to_string(),
            online_name.trim().to_string(),
            "--no-launch".to_string(),
        ];

        if let Some(cn) = custom_name.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--name".to_string());
            args.push(cn.to_string());
        }

        if let Some(loc) = install_location.map(str::trim).filter(|s| !s.is_empty()) {
            let _ = fs::create_dir_all(loc);
            args.push("--location".to_string());
            args.push(loc.to_string());
        }

        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (ok, stdout, stderr) = run_wsl_utf16(&arg_refs);
        if ok {
            (true, effective.clone(), format!("{} 배포판을 설치했습니다.", effective))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (
                false,
                effective.clone(),
                if err.is_empty() { format!("{} 설치 실패", effective) } else { err },
            )
        }
    }

    pub fn unregister_distro(&self, distro: &str) -> (bool, String) {
        self.kill_keeper(distro);
        let (ok, stdout, stderr) = run_wsl_utf16(&["--unregister", distro]);
        if ok {
            (true, format!("{} 배포판을 완전히 삭제했습니다.", distro))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { format!("{} 삭제 실패", distro) } else { err })
        }
    }

    pub fn open_terminal(&self, distro: &str) -> bool {
        if Command::new("wt.exe")
            .args(["-w", "0", "new-tab", "wsl.exe", "-d", distro])
            .spawn()
            .is_ok()
        {
            return true;
        }
        Command::new("wsl.exe").args(["-d", distro]).spawn().is_ok()
    }

    pub fn open_explorer(&self, distro: &str) -> bool {
        let unc = format!(r"\\wsl.localhost\{}", distro);
        Command::new("explorer.exe").arg(unc).spawn().is_ok()
    }

    pub fn open_vscode(&self, distro: &str) -> bool {
        Command::new("cmd.exe")
            .args(["/c", "code", "--remote", &format!("wsl+{}", distro), "/home"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .is_ok()
    }

    pub fn set_default_distro(&self, distro: &str) -> (bool, String) {
        let (ok, stdout, stderr) = run_wsl_utf16(&["--set-default", distro]);
        if ok {
            (true, format!("'{}' 배포판을 기본 WSL 배포판으로 지정했습니다.", distro))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { "기본 배포판 지정 실패".to_string() } else { err })
        }
    }

    /// Compacts a distro's ext4.vhdx virtual disk to reclaim unused Windows host space.
    /// Shuts down WSL first to unlock the VHDX, then runs `diskpart /s` via a single UAC batch.
    pub fn compact_vhdx(&self, distro: &str, vhdx_path: &str) -> (bool, String) {
        if vhdx_path.trim().is_empty() || !std::path::Path::new(vhdx_path).exists() {
            return (false, format!("'{}'의 VHDX 파일을 찾을 수 없습니다.", distro));
        }

        let before = fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(0);
        let (sd_ok, sd_msg) = self.shutdown_all();
        if !sd_ok {
            return (false, format!("압축 전 WSL 종료 실패: {}", sd_msg));
        }
        std::thread::sleep(std::time::Duration::from_millis(800));

        let tmp_dir = std::env::temp_dir().join("WSLManager");
        let _ = fs::create_dir_all(&tmp_dir);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dp_script = tmp_dir.join(format!("compact_{:x}.txt", stamp));
        let script_body = format!(
            "select vdisk file=\"{}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\nexit\r\n",
            vhdx_path
        );
        if let Err(e) = fs::write(&dp_script, script_body.as_bytes()) {
            return (false, format!("diskpart 스크립트 생성 실패: {}", e));
        }

        let cmd = format!("diskpart /s \"{}\"", dp_script.to_string_lossy());
        let elev = run_elevated_batch(&[cmd]);
        let _ = fs::remove_file(&dp_script);

        if elev.user_cancelled {
            return (false, "UAC 권한 상승이 취소되어 VHDX 압축을 중단했습니다.".to_string());
        }
        if !elev.success {
            return (false, format!("VHDX 압축 실패: {}", elev.message));
        }

        let after = fs::metadata(vhdx_path).map(|m| m.len()).unwrap_or(before);
        let saved = before.saturating_sub(after);
        if saved > 0 {
            (
                true,
                format!(
                    "'{}' VHDX 압축 완료: {} → {} ({} 절약)",
                    distro,
                    format_bytes(before),
                    format_bytes(after),
                    format_bytes(saved)
                ),
            )
        } else {
            (
                true,
                format!(
                    "'{}' VHDX 압축 완료 (현재 {} — 이미 최적화됨)",
                    distro,
                    format_bytes(after)
                ),
            )
        }
    }

    pub fn get_docker_containers(&self, distro: &str) -> Result<(String, Vec<DockerContainer>), String> {
        if distro.trim().is_empty() {
            return Err("대상 WSL 배포판을 선택하세요.".to_string());
        }

        // Try docker first (default user, then root if permission denied)
        if let Some(res) = self.try_query_runtime(distro, "docker") {
            return res.map(|list| ("docker".to_string(), list));
        }

        // Fallback to podman if available
        if let Some(res) = self.try_query_runtime(distro, "podman") {
            return res.map(|list| ("podman".to_string(), list));
        }

        Err(format!(
            "'{}' 배포판에서 Docker/Podman을 찾을 수 없거나 데몬이 실행 중이 아닙니다.",
            distro
        ))
    }

    fn try_query_runtime(&self, distro: &str, runtime: &str) -> Option<Result<Vec<DockerContainer>, String>> {
        let (ok, stdout, stderr) = run_wsl_utf8(&["-d", distro, "--", runtime, "ps", "-a", "--format", "json"]);
        if ok {
            return Some(Ok(parse_docker_json(&stdout, runtime, false)));
        }

        let err_low = stderr.to_ascii_lowercase();
        if err_low.contains("not found") || err_low.contains("no such file") {
            return None;
        }

        // Retry with -u root if socket permission denied
        if err_low.contains("permission denied") {
            let (ok_r, stdout_r, stderr_r) =
                run_wsl_utf8(&["-d", distro, "-u", "root", "--", runtime, "ps", "-a", "--format", "json"]);
            if ok_r {
                return Some(Ok(parse_docker_json(&stdout_r, runtime, true)));
            }
            return Some(Err(pick_msg(&stderr_r, &stdout_r)));
        }

        // Older docker/podman fallback without --format json
        if err_low.contains("template") || err_low.contains("invalid") {
            let (ok_t, stdout_t, stderr_t) = run_wsl_utf8(&[
                "-d",
                distro,
                "--",
                runtime,
                "ps",
                "-a",
                "--format",
                "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}\t{{.Ports}}",
            ]);
            if ok_t {
                return Some(Ok(parse_docker_tsv(&stdout_t, runtime, false)));
            }
            return Some(Err(pick_msg(&stderr_t, &stdout_t)));
        }

        Some(Err(pick_msg(&stderr, &stdout)))
    }

    pub fn docker_container_action(
        &self,
        distro: &str,
        runtime: &str,
        use_root: bool,
        action: &str,
        container_id: &str,
        container_name: &str,
    ) -> (bool, String) {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let build_args = |as_root: bool| -> Vec<&str> {
            let mut a = vec!["-d", distro];
            if as_root {
                a.extend(["-u", "root"]);
            }
            a.extend(["--", rt]);
            match action {
                "start" => a.extend(["start", container_id]),
                "stop" => a.extend(["stop", container_id]),
                "restart" => a.extend(["restart", container_id]),
                "rm" => a.extend(["rm", "-f", container_id]),
                _ => {}
            }
            a
        };

        if !matches!(action, "start" | "stop" | "restart" | "rm") {
            return (false, "알 수 없는 컨테이너 명령입니다.".to_string());
        }

        let args = build_args(use_root);
        let (mut ok, mut stdout, mut stderr) = run_wsl_utf8(&args);
        if !ok && !use_root && stderr.to_ascii_lowercase().contains("permission denied") {
            let root_args = build_args(true);
            (ok, stdout, stderr) = run_wsl_utf8(&root_args);
        }

        if ok {
            let verb = match action {
                "start" => "시작",
                "stop" => "중지",
                "restart" => "재시작",
                "rm" => "삭제",
                _ => "처리",
            };
            (true, format!("컨테이너 '{}' {} 완료", container_name, verb))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { format!("'{}' 명령 실패", container_name) } else { err })
        }
    }

    pub fn open_docker_logs(&self, distro: &str, runtime: &str, use_root: bool, container_name: &str) -> bool {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let mut wt_args = vec!["-w", "0", "new-tab", "wsl.exe", "-d", distro];
        if use_root {
            wt_args.extend(["-u", "root"]);
        }
        wt_args.extend(["--", rt, "logs", "-f", "--tail", "100", container_name]);
        if Command::new("wt.exe").args(&wt_args).spawn().is_ok() {
            return true;
        }
        let mut wsl_args = vec!["-d", distro];
        if use_root {
            wsl_args.extend(["-u", "root"]);
        }
        wsl_args.extend(["--", rt, "logs", "-f", "--tail", "100", container_name]);
        Command::new("wsl.exe").args(&wsl_args).spawn().is_ok()
    }

    pub fn open_docker_shell(&self, distro: &str, runtime: &str, use_root: bool, container_name: &str) -> bool {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let shell_cmd = "command -v bash >/dev/null 2>&1 && exec bash || exec sh";
        let mut wt_args = vec!["-w", "0", "new-tab", "wsl.exe", "-d", distro];
        if use_root {
            wt_args.extend(["-u", "root"]);
        }
        wt_args.extend(["--", rt, "exec", "-it", container_name, "sh", "-c", shell_cmd]);
        if Command::new("wt.exe").args(&wt_args).spawn().is_ok() {
            return true;
        }
        let mut wsl_args = vec!["-d", distro];
        if use_root {
            wsl_args.extend(["-u", "root"]);
        }
        wsl_args.extend(["--", rt, "exec", "-it", container_name, "sh", "-c", shell_cmd]);
        Command::new("wsl.exe").args(&wsl_args).spawn().is_ok()
    }

    pub fn docker_compose_action(
        &self,
        distro: &str,
        runtime: &str,
        use_root: bool,
        project: &str,
        container_ids: &[String],
        action: &str,
    ) -> (bool, String) {
        if container_ids.is_empty() {
            return (false, format!("'{}' 스택에 해당하는 컨테이너가 없습니다.", project));
        }
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        if !matches!(action, "start" | "stop" | "restart") {
            return (false, "지원하지 않는 스택 명령입니다.".to_string());
        }

        let build_args = |as_root: bool| -> Vec<String> {
            let mut a = vec!["-d".to_string(), distro.to_string()];
            if as_root {
                a.extend(["-u".to_string(), "root".to_string()]);
            }
            a.extend(["--".to_string(), rt.to_string(), action.to_string()]);
            a.extend(container_ids.iter().cloned());
            a
        };

        let a1 = build_args(use_root);
        let refs1: Vec<&str> = a1.iter().map(String::as_str).collect();
        let (mut ok, mut stdout, mut stderr) = run_wsl_utf8(&refs1);
        if !ok && !use_root && stderr.to_ascii_lowercase().contains("permission denied") {
            let a2 = build_args(true);
            let refs2: Vec<&str> = a2.iter().map(String::as_str).collect();
            (ok, stdout, stderr) = run_wsl_utf8(&refs2);
        }

        if ok {
            let verb = match action {
                "start" => "전체 시작",
                "stop" => "전체 중지",
                _ => "전체 재시작",
            };
            (
                true,
                format!("Compose 스택 '{}' ({}개) {} 완료", project, container_ids.len(), verb),
            )
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { format!("스택 '{}' 제어 실패", project) } else { err })
        }
    }

    pub fn get_docker_stats(
        &self,
        distro: &str,
        runtime: &str,
        use_root: bool,
    ) -> Result<HashMap<String, String>, String> {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let fmt = "{{.ID}}\t{{.CPUPerc}}\t{{.MemUsage}}";
        let mut args = vec!["-d", distro];
        if use_root {
            args.extend(["-u", "root"]);
        }
        args.extend(["--", rt, "stats", "--no-stream", "--format", fmt]);

        let (mut ok, mut stdout, mut stderr) = run_wsl_utf8(&args);
        if !ok && !use_root && stderr.to_ascii_lowercase().contains("permission denied") {
            let root_args = vec!["-d", distro, "-u", "root", "--", rt, "stats", "--no-stream", "--format", fmt];
            (ok, stdout, stderr) = run_wsl_utf8(&root_args);
        }
        if !ok {
            return Err(pick_msg(&stderr, &stdout));
        }

        let mut map = HashMap::new();
        for line in stdout.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 3 {
                let id = cols[0].trim();
                let cpu = cols[1].trim();
                let mem_short = cols[2].split('/').next().unwrap_or(cols[2]).trim();
                map.insert(id.to_string(), format!("{} / {}", cpu, mem_short));
            }
        }
        Ok(map)
    }

    pub fn get_docker_disk_usage(&self, distro: &str, runtime: &str, use_root: bool) -> String {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let mut args = vec!["-d", distro];
        if use_root {
            args.extend(["-u", "root"]);
        }
        args.extend(["--", rt, "system", "df"]);
        let (ok, stdout, _) = run_wsl_utf8(&args);
        if ok {
            stdout.trim().to_string()
        } else {
            String::new()
        }
    }

    pub fn prune_docker(&self, distro: &str, runtime: &str, use_root: bool) -> (bool, String) {
        let rt = if runtime.trim().is_empty() { "docker" } else { runtime };
        let mut args = vec!["-d", distro];
        if use_root {
            args.extend(["-u", "root"]);
        }
        args.extend(["--", rt, "system", "prune", "-f"]);

        let (mut ok, mut stdout, mut stderr) = run_wsl_utf8(&args);
        if !ok && !use_root && stderr.to_ascii_lowercase().contains("permission denied") {
            let root_args = vec!["-d", distro, "-u", "root", "--", rt, "system", "prune", "-f"];
            (ok, stdout, stderr) = run_wsl_utf8(&root_args);
        }

        if ok {
            let reclaimed = stdout
                .lines()
                .rev()
                .find(|l| l.to_ascii_lowercase().contains("reclaimed"))
                .map(|l| l.trim().to_string())
                .unwrap_or_else(|| "미사용 컨테이너/이미지/캐시 정리 완료".to_string());
            (true, format!("Docker 정리 완료 ({})", reclaimed))
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, if err.is_empty() { "Docker 정리 실패".to_string() } else { err })
        }
    }

    pub fn get_wsl_system_status(&self) -> String {
        let (_, ver, _) = run_wsl_utf16(&["--version"]);
        let (_, st, _) = run_wsl_utf16(&["--status"]);
        let mut out = String::new();
        if !ver.trim().is_empty() {
            out.push_str("=== wsl --version ===\r\n");
            out.push_str(&ver.trim().replace("\r\n", "\n").replace('\n', "\r\n"));
            out.push_str("\r\n\r\n");
        }
        if !st.trim().is_empty() {
            out.push_str("=== wsl --status ===\r\n");
            out.push_str(&st.trim().replace("\r\n", "\n").replace('\n', "\r\n"));
        }
        if out.is_empty() {
            "WSL 상태 정보를 가져올 수 없습니다. WSL이 설치되어 있는지 확인하세요.".to_string()
        } else {
            out
        }
    }

    pub fn update_wsl(&self) -> (bool, String) {
        let (ok, stdout, stderr) = run_wsl_utf16(&["--update"]);
        let msg = pick_msg(&stdout, &stderr);
        if ok {
            (true, if msg.is_empty() { "WSL 커널/런타임 업데이트 완료".to_string() } else { msg })
        } else {
            (false, if msg.is_empty() { "WSL 업데이트 실패 (관리자 권한 필요할 수 있음)".to_string() } else { msg })
        }
    }

    pub fn set_default_wsl_version_2(&self) -> (bool, String) {
        let (ok, stdout, stderr) = run_wsl_utf16(&["--set-default-version", "2"]);
        let msg = pick_msg(&stdout, &stderr);
        if ok {
            (true, "기본 WSL 버전을 WSL2로 설정했습니다.".to_string())
        } else {
            (false, if msg.is_empty() { "WSL2 기본 버전 설정 실패".to_string() } else { msg })
        }
    }

    pub fn move_distro(&self, distro: &str, target_dir: &str) -> (bool, String) {
        if distro.trim().is_empty() || target_dir.trim().is_empty() {
            return (false, "이동할 배포판과 대상 폴더를 지정하세요.".to_string());
        }
        let _ = fs::create_dir_all(target_dir);
        let tmp_tar = PathBuf::from(target_dir).join(format!(".wslmanager_move_{}.tar", distro));
        let tmp_str = tmp_tar.to_string_lossy().to_string();

        let _ = self.terminate_distro(distro);
        let (exp_ok, exp_msg) = self.export_distro(distro, &tmp_str);
        if !exp_ok {
            let _ = fs::remove_file(&tmp_tar);
            return (false, format!("이동 전 백업 실패: {}", exp_msg));
        }
        let tar_size = fs::metadata(&tmp_tar).map(|m| m.len()).unwrap_or(0);
        if tar_size == 0 {
            let _ = fs::remove_file(&tmp_tar);
            return (false, "임시 백업 파일 크기가 0바이트여서 이동을 중단했습니다.".to_string());
        }

        let (unreg_ok, unreg_msg) = self.unregister_distro(distro);
        if !unreg_ok {
            return (
                false,
                format!("기존 배포판 등록 해제 실패 (백업 보존됨: {}): {}", tmp_str, unreg_msg),
            );
        }

        let (imp_ok, imp_msg) = self.import_distro(distro, target_dir, &tmp_str);
        if imp_ok {
            let _ = fs::remove_file(&tmp_tar);
            (true, format!("'{}' 배포판을 '{}' 경로로 이동 완료했습니다.", distro, target_dir))
        } else {
            (
                false,
                format!("새 위치 가져오기 실패 (백업 보존됨: {}): {}", tmp_str, imp_msg),
            )
        }
    }

    pub fn clone_distro(&self, source: &str, new_name: &str, target_dir: &str) -> (bool, String) {
        if source.trim().is_empty() || new_name.trim().is_empty() || target_dir.trim().is_empty() {
            return (false, "원본 배포판, 새 이름, 대상 폴더를 모두 입력하세요.".to_string());
        }
        if source.eq_ignore_ascii_case(new_name.trim()) {
            return (false, "복제할 새 배포판 이름은 원본과 달라야 합니다.".to_string());
        }
        let _ = fs::create_dir_all(target_dir);
        let tmp_tar = PathBuf::from(target_dir).join(format!(".wslmanager_clone_{}.tar", new_name.trim()));
        let tmp_str = tmp_tar.to_string_lossy().to_string();

        let (exp_ok, exp_msg) = self.export_distro(source, &tmp_str);
        if !exp_ok {
            let _ = fs::remove_file(&tmp_tar);
            return (false, format!("복제용 내보내기 실패: {}", exp_msg));
        }

        let (imp_ok, imp_msg) = self.import_distro(new_name.trim(), target_dir, &tmp_str);
        let _ = fs::remove_file(&tmp_tar);
        if imp_ok {
            (true, format!("'{}' → '{}' 복제 완료 ({})", source, new_name.trim(), target_dir))
        } else {
            (false, format!("복제본 가져오기 실패: {}", imp_msg))
        }
    }

    pub fn load_etc_wsl_conf(&self, distro: &str) -> String {
        if distro.trim().is_empty() {
            return String::new();
        }
        let (ok, stdout, _) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "cat", "/etc/wsl.conf"]);
        if ok && !stdout.trim().is_empty() {
            stdout.replace("\r\n", "\n").replace('\n', "\r\n")
        } else {
            "[boot]\r\nsystemd=true\r\n".to_string()
        }
    }

    pub fn save_etc_wsl_conf(&self, distro: &str, content: &str) -> (bool, String) {
        if distro.trim().is_empty() {
            return (false, "배포판을 선택하세요.".to_string());
        }
        let normalized = content.replace("\r\n", "\n");
        let escaped = normalized.replace('\'', "'\"'\"'");
        let cmd = format!("printf '%s\\n' '{}' > /etc/wsl.conf", escaped);
        let (ok, stdout, stderr) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "sh", "-c", &cmd]);
        if ok {
            (
                true,
                format!("'{}'의 /etc/wsl.conf를 저장했습니다. 배포판을 종료 후 재시작하면 적용됩니다.", distro),
            )
        } else {
            let err = pick_msg(&stderr, &stdout);
            (false, format!("/etc/wsl.conf 저장 실패: {}", err))
        }
    }

    pub fn enable_systemd_in_distro(&self, distro: &str) -> (bool, String) {
        if distro.trim().is_empty() {
            return (false, "배포판을 선택하세요.".to_string());
        }
        let current = self.load_etc_wsl_conf(distro).replace("\r\n", "\n");
        let updated = if current.to_ascii_lowercase().contains("systemd=") {
            current
                .lines()
                .map(|l| {
                    if l.trim().to_ascii_lowercase().starts_with("systemd=") {
                        "systemd=true".to_string()
                    } else {
                        l.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        } else if current.to_ascii_lowercase().contains("[boot]") {
            current.replacen("[boot]", "[boot]\nsystemd=true", 1)
        } else {
            format!("[boot]\nsystemd=true\n\n{}", current.trim())
        };
        self.save_etc_wsl_conf(distro, &updated)
    }

    pub fn run_distro_command(&self, distro: &str, command: &str, as_root: bool) -> (bool, String) {
        if distro.trim().is_empty() || command.trim().is_empty() {
            return (false, "배포판과 실행할 명령을 입력하세요.".to_string());
        }
        let mut args = vec!["-d", distro];
        if as_root {
            args.extend(["-u", "root"]);
        }
        args.extend(["--", "sh", "-c", command]);
        let (ok, stdout, stderr) = run_wsl_utf8(&args);
        let mut combined = String::new();
        if !stdout.trim().is_empty() {
            combined.push_str(stdout.trim_end());
        }
        if !stderr.trim().is_empty() {
            if !combined.is_empty() {
                combined.push_str("\n--- stderr ---\n");
            }
            combined.push_str(stderr.trim_end());
        }
        if combined.is_empty() {
            combined = if ok { "(출력 없음 — 성공)".to_string() } else { "(출력 없음 — 실패)".to_string() };
        }
        (ok, combined.replace("\r\n", "\n").replace('\n', "\r\n"))
    }

    pub fn open_passwd_terminal(&self, distro: &str) -> bool {
        let script = "u=$(awk -F: '$3>=1000 && $3<60000 {print $1; exit}' /etc/passwd); \
                      echo \"비밀번호를 변경할 사용자: ${u:-root}\"; passwd \"${u:-root}\"; echo; read -p '엔터를 누르면 닫힙니다...' _";
        if Command::new("wt.exe")
            .args(["-w", "0", "new-tab", "wsl.exe", "-d", distro, "-u", "root", "--", "sh", "-c", script])
            .spawn()
            .is_ok()
        {
            return true;
        }
        Command::new("wsl.exe")
            .args(["-d", distro, "-u", "root", "--", "sh", "-c", script])
            .spawn()
            .is_ok()
    }

    pub fn kill_all_keepers(&self) {
        let mut map = self.keepers.lock().unwrap();
        for (_, mut child) in map.drain() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn kill_keeper(&self, distro: &str) {
        if let Some(mut child) = self.keepers.lock().unwrap().remove(&distro.to_ascii_lowercase()) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_wsl_utf16(args: &[&str]) -> (bool, String, String) {
    match Command::new("wsl.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => (
            out.status.success(),
            decode_utf16le_strip_nul(&out.stdout),
            decode_utf16le_strip_nul(&out.stderr),
        ),
        Err(e) => (false, String::new(), e.to_string()),
    }
}

fn run_wsl_utf8(args: &[&str]) -> (bool, String, String) {
    match Command::new("wsl.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).replace('\0', ""),
            String::from_utf8_lossy(&out.stderr).replace('\0', ""),
        ),
        Err(e) => (false, String::new(), e.to_string()),
    }
}

fn decode_utf16le_strip_nul(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // Detect UTF-16LE (wsl.exe standard) vs UTF-8
    let looks_utf16 = bytes.len() >= 2 && (bytes[1] == 0 || (bytes[0] == 0xFF && bytes[1] == 0xFE));
    if looks_utf16 {
        let mut u16s = Vec::with_capacity(bytes.len() / 2);
        let mut iter = bytes.chunks_exact(2);
        for chunk in &mut iter {
            let v = u16::from_le_bytes([chunk[0], chunk[1]]);
            if v != 0 && v != 0xFEFF {
                u16s.push(v);
            }
        }
        String::from_utf16_lossy(&u16s)
    } else {
        String::from_utf8_lossy(bytes).replace('\0', "")
    }
}

fn pick_msg(stderr: &str, stdout: &str) -> String {
    let s = if stderr.trim().is_empty() { stdout } else { stderr };
    s.trim().to_string()
}

pub fn parse_distro_list(cleaned: &str) -> Vec<WslDistro> {
    let mut list = Vec::new();
    let mut header_skipped = false;

    for raw_line in cleaned.replace("\r\n", "\n").lines() {
        let line = raw_line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        if let Some(parsed) = parse_single_distro_line(line) {
            header_skipped = true;
            list.push(parsed);
        } else if !header_skipped {
            header_skipped = true;
        }
    }
    list
}

fn parse_single_distro_line(line: &str) -> Option<WslDistro> {
    let trimmed_start = line.trim_start();
    let (is_default, rest) = if let Some(after_star) = trimmed_start.strip_prefix('*') {
        (true, after_star.trim_start())
    } else {
        (false, trimmed_start)
    };

    // Split from right: last token = version (digits), second-to-last = state
    let mut rsplit = rest.rsplitn(3, char::is_whitespace);
    let ver_str = rsplit.next()?.trim();
    let version: u32 = ver_str.parse().ok()?;

    let remainder = rest[..rest.len() - ver_str.len()].trim_end();
    let state_idx = remainder.rfind(char::is_whitespace)?;
    let state_str = remainder[state_idx..].trim();
    let name = remainder[..state_idx].trim();

    if name.is_empty() {
        return None;
    }

    let state = match state_str.to_ascii_lowercase().as_str() {
        "running" => WslDistroState::Running,
        "stopped" => WslDistroState::Stopped,
        "installing" => WslDistroState::Installing,
        _ => WslDistroState::Unknown,
    };

    Some(WslDistro {
        name: name.to_string(),
        state,
        wsl_version: version,
        is_default,
        vhdx_path: None,
        vhdx_size_bytes: 0,
        linux_used_bytes: 0,
        linux_total_bytes: 0,
        disk_share_percent: 0.0,
        internal_ip: "-".to_string(),
    })
}

pub fn parse_online_distros(cleaned: &str) -> Vec<OnlineWslDistro> {
    let mut list = Vec::new();
    let mut after_header = false;
    for raw_line in cleaned.replace("\r\n", "\n").lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if !after_header {
            let up = line.to_ascii_uppercase();
            if up.contains("NAME") && up.contains("FRIENDLY") {
                after_header = true;
            }
            continue;
        }
        if let Some(split_pos) = line.find("  ") {
            let name = line[..split_pos].trim();
            let friendly = line[split_pos..].trim();
            if !name.is_empty() {
                list.push(OnlineWslDistro {
                    name: name.to_string(),
                    friendly_name: if friendly.is_empty() {
                        name.to_string()
                    } else {
                        friendly.to_string()
                    },
                });
            }
        }
    }
    list
}

fn get_vhdx_info_from_registry() -> HashMap<String, (String, u64)> {
    let mut map = HashMap::new();
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Lxss");
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return map;
        }

        let mut index = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            index += 1;

            let mut sub_hkey: HKEY = null_mut();
            if RegOpenKeyExW(hkey, name_buf.as_ptr(), 0, KEY_READ, &mut sub_hkey) == ERROR_SUCCESS {
                let distro_name = reg_read_string(sub_hkey, "DistributionName");
                let base_path_raw = reg_read_string(sub_hkey, "BasePath");
                let vhd_file = reg_read_string(sub_hkey, "VhdFileName");
                RegCloseKey(sub_hkey);

                if let (Some(dname), Some(mut bp)) = (distro_name, base_path_raw) {
                    if let Some(stripped) = bp.strip_prefix(r"\\?\") {
                        bp = stripped.to_string();
                    }
                    let file_name = vhd_file
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "ext4.vhdx".to_string());
                    let mut candidate = PathBuf::from(&bp).join(file_name);

                    if !candidate.exists() {
                        if let Ok(entries) = fs::read_dir(&bp) {
                            for e in entries.flatten() {
                                let p = e.path();
                                if p.extension()
                                    .and_then(|x| x.to_str())
                                    .map(|x| x.eq_ignore_ascii_case("vhdx"))
                                    .unwrap_or(false)
                                {
                                    candidate = p;
                                    break;
                                }
                            }
                        }
                    }

                    let size = fs::metadata(&candidate).map(|m| m.len()).unwrap_or(0);
                    map.insert(
                        dname.to_ascii_lowercase(),
                        (candidate.to_string_lossy().to_string(), size),
                    );
                }
            }
        }

        RegCloseKey(hkey);
    }
    map
}

fn parse_docker_json(stdout: &str, runtime: &str, use_root: bool) -> Vec<DockerContainer> {
    let mut list = Vec::new();
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return list;
    }

    let values: Vec<serde_json::Value> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else {
        trimmed
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok())
            .collect()
    };

    for v in values {
        let id = v.get("ID").or_else(|| v.get("Id")).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let name = v
            .get("Names")
            .and_then(|x| {
                x.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| x.as_array().and_then(|a| a.first()).and_then(|s| s.as_str()).map(|s| s.to_string()))
            })
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string();
        let image = v.get("Image").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let state = v.get("State").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let status = v.get("Status").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let raw_ports = v.get("Ports").and_then(|x| x.as_str()).unwrap_or("");
        let labels = v.get("Labels").and_then(|x| x.as_str()).unwrap_or("");

        let project = extract_compose_project(labels);
        let (ports_display, primary_host_port) = simplify_docker_ports(raw_ports);

        if !id.is_empty() || !name.is_empty() {
            list.push(DockerContainer {
                id,
                name,
                project,
                image,
                state,
                status,
                ports_display,
                primary_host_port,
                runtime: runtime.to_string(),
                use_root,
                stats_text: "-".to_string(),
            });
        }
    }

    sort_containers(&mut list);
    list
}

fn parse_docker_tsv(stdout: &str, runtime: &str, use_root: bool) -> Vec<DockerContainer> {
    let mut list = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 5 {
            continue;
        }
        let raw_ports = parts.get(5).copied().unwrap_or("");
        let (ports_display, primary_host_port) = simplify_docker_ports(raw_ports);
        list.push(DockerContainer {
            id: parts[0].trim().to_string(),
            name: parts[1].trim().trim_start_matches('/').to_string(),
            project: "-".to_string(),
            image: parts[2].trim().to_string(),
            state: parts[3].trim().to_string(),
            status: parts[4].trim().to_string(),
            ports_display,
            primary_host_port,
            runtime: runtime.to_string(),
            use_root,
            stats_text: "-".to_string(),
        });
    }
    sort_containers(&mut list);
    list
}

fn sort_containers(list: &mut [DockerContainer]) {
    list.sort_by(|a, b| {
        b.is_running()
            .cmp(&a.is_running())
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.name.cmp(&b.name))
    });
}

fn extract_compose_project(labels: &str) -> String {
    for kv in labels.split(',') {
        if let Some(val) = kv.trim().strip_prefix("com.docker.compose.project=") {
            if !val.trim().is_empty() {
                return val.trim().to_string();
            }
        }
    }
    "-".to_string()
}

fn simplify_docker_ports(raw: &str) -> (String, Option<u16>) {
    if raw.trim().is_empty() {
        return ("-".to_string(), None);
    }

    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut first_host_port: Option<u16> = None;

    for token in raw.split(',') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        let simplified = if let Some((host_part, container_part)) = t.split_once("->") {
            let host_port_str = host_part.rsplit(':').next().unwrap_or(host_part).trim();
            if first_host_port.is_none() {
                if let Ok(p) = host_port_str.parse::<u16>() {
                    first_host_port = Some(p);
                }
            }
            let c_port = container_part.trim().trim_end_matches("/tcp");
            format!("{}:{}", host_port_str, c_port)
        } else {
            t.trim_end_matches("/tcp").to_string()
        };

        if seen.insert(simplified.clone()) {
            ordered.push(simplified);
        }
    }

    if ordered.is_empty() {
        ("-".to_string(), first_host_port)
    } else {
        (ordered.join(", "), first_host_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_live_distros_disk_ip_docker_and_online() {
        let cli = WslCliService::new();

        // 1. Installed distros + VHDX + df -B1 / + IP
        let distros = cli.get_distros(true);
        println!("DISTROS ({}):", distros.len());
        for d in &distros {
            println!(
                "  name={} default={} state={:?} v={} ip={} vhdx={} linux_used={} share={:.1}%",
                d.name,
                d.is_default,
                d.state,
                d.wsl_version,
                d.internal_ip,
                crate::models::format_bytes(d.vhdx_size_bytes),
                crate::models::format_bytes(d.linux_used_bytes),
                d.disk_share_percent
            );
        }
        assert!(!distros.is_empty(), "Expected at least one WSL distro");

        // 2. Online distros list (for Add Distro dialog)
        let online = cli.get_online_distros();
        println!("ONLINE DISTROS: {} items (first={:?})", online.len(), online.first());
        assert!(!online.is_empty(), "Expected online distros from wsl --list --online");

        // 3. Running distro: listening ports + Docker containers
        if let Some(running) = distros.iter().find(|d| d.is_running()) {
            let ports = cli.get_listening_tcp_ports(&running.name);
            println!("LISTENING TCP PORTS in {}: {:?}", running.name, ports);

            let docker = cli.get_docker_containers(&running.name);
            match docker {
                Ok((rt, list)) => {
                    let run_cnt = list.iter().filter(|c| c.is_running()).count();
                    println!("DOCKER ({}): {} running / {} total", rt, run_cnt, list.len());
                    for c in list.iter().take(5) {
                        println!(
                            "  [{}] {} | proj={} | img={} | ports={} (primary={:?}) | {}",
                            c.state, c.name, c.project, c.image, c.ports_display, c.primary_host_port, c.status
                        );
                    }
                }
                Err(e) => println!("DOCKER NOTE: {}", e),
            }
        }
    }
}

unsafe fn reg_read_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let wname = to_wide(value_name);
    let mut reg_type = 0u32;
    let mut buf = [0u16; 1024];
    let mut byte_len = (buf.len() * 2) as u32;
    if RegQueryValueExW(
        hkey,
        wname.as_ptr(),
        null_mut(),
        &mut reg_type,
        buf.as_mut_ptr() as *mut u8,
        &mut byte_len,
    ) == ERROR_SUCCESS
        && reg_type == REG_SZ
    {
        return Some(from_wide_slice(&buf));
    }
    None
}
