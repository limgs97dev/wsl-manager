use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::elevation::run_elevated_batch;
use crate::models::{default_id, ClusterNode};
use crate::monitor::ResourceMonitor;
use crate::power_tools::{
    is_important_service, kill_wsl_process, list_listening_ports, list_systemd_services,
    systemd_service_action,
};
use crate::remote_access::RemoteAccessService;
use crate::remote_screen::{
    capture_screen_jpeg_for_monitor, get_system_clipboard_text, inject_remote_input,
    inspect_tailremote, launch_or_open_tailremote, list_monitors, set_system_clipboard_text,
    RemoteInputEvent,
};
use crate::server_ops::{
    create_directory_safe, delete_path_safe, detect_primary_mac, execute_power_action,
    list_directory_entries, list_file_roots, list_usb_devices, sanitize_filename,
    send_wol_magic_packet, set_keep_awake, usb_device_action,
};
use crate::settings::SettingsService;
use crate::win32_util::get_drive_free_and_total;
use crate::wsl_cli::WslCliService;

const WEB_UI_HTML: &str = include_str!("web_ui.html");
pub const DISCOVERY_UDP_PORT: u16 = 19481;
const DISCOVERY_MAGIC: &str = "WSLM_DISCOVER_V1";

#[link(name = "advapi32")]
extern "system" {
    fn SystemFunction036(random_buffer: *mut u8, random_buffer_length: u32) -> u8;
}

pub fn generate_secure_token() -> String {
    let mut buf = [0u8; 16];
    let ok = unsafe { SystemFunction036(buf.as_mut_ptr(), buf.len() as u32) };
    if ok == 0 {
        // Fallback entropy if RtlGenRandom somehow fails
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0x1234_5678);
        let pid = std::process::id() as u128;
        let combined = nanos ^ (pid.rotate_left(33));
        buf = combined.to_le_bytes();
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn local_hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows-PC".to_string())
}

pub fn build_pairing_code(host: &str, port: u16, token: &str) -> String {
    format!("wslm://{}:{}#{}", host.trim(), port, token.trim())
}

pub fn parse_pairing_code(raw: &str) -> Result<ClusterNode, String> {
    let s = raw.trim();
    let rest = s
        .strip_prefix("wslm://")
        .ok_or_else(|| "올바른 연결 코드 형식이 아닙니다. (예: wslm://192.168.0.10:19480#토큰)".to_string())?;
    let (addr_part, token_part) = rest
        .split_once('#')
        .ok_or_else(|| "연결 코드에 보안 토큰(#...)이 누락되었습니다.".to_string())?;
    let token = token_part.trim().to_string();
    if token.len() < 8 {
        return Err("보안 토큰이 너무 짧습니다.".to_string());
    }
    let (host, port) = if let Some((h, p)) = addr_part.rsplit_once(':') {
        let port_num: u16 = p.trim().parse().map_err(|_| "포트 번호가 올바르지 않습니다.".to_string())?;
        (h.trim().to_string(), port_num)
    } else {
        (addr_part.trim().to_string(), 19480)
    };
    if host.is_empty() {
        return Err("호스트 IP 주소가 비어 있습니다.".to_string());
    }
    Ok(ClusterNode {
        id: format!("node_{}", default_id()),
        name: host.clone(),
        host,
        port,
        token,
        mac_address: String::new(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDistroInfo {
    pub name: String,
    pub is_running: bool,
    pub is_default: bool,
    pub internal_ip: String,
    pub vhdx_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteDockerInfo {
    pub id: String,
    pub name: String,
    pub project: String,
    pub image: String,
    pub state: String,
    pub is_running: bool,
    pub ports: String,
    pub runtime: String,
    pub use_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeStatusSnapshot {
    pub hostname: String,
    pub lan_ip: String,
    pub tailscale_ip: String,
    pub ssh_port: u16,
    pub ssh_user: String,
    pub cpu_percent: f64,
    pub ram_percent: f64,
    pub ram_used_gb: f64,
    pub ram_limit_gb: f64,
    pub disk_vhdx_gb: f64,
    pub host_free_gb: f64,
    pub distros: Vec<RemoteDistroInfo>,
    pub docker_running: usize,
    pub docker_total: usize,
    #[serde(default)]
    pub mac_address: String,
    #[serde(default)]
    pub keep_awake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredPeer {
    pub hostname: String,
    pub lan_ip: String,
    pub tailscale_ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WslActionReq {
    action: String,
    #[serde(default)]
    distro: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DockerActionReq {
    distro: String,
    runtime: String,
    use_root: bool,
    action: String,
    id: String,
    name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecReq {
    distro: String,
    command: String,
    #[serde(default)]
    as_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemotePortInfo {
    protocol: String,
    port: u16,
    bind_addr: String,
    process_name: String,
    pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KillPortReq {
    distro: String,
    pid: u32,
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteServiceInfo {
    unit: String,
    active_state: String,
    sub_state: String,
    description: String,
    important: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceActionReq {
    distro: String,
    unit: String,
    action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterNodeWebItem {
    id: String,
    name: String,
    host: String,
    port: u16,
    mac_address: String,
    online: bool,
    error: String,
    snapshot: Option<NodeStatusSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterActionReq {
    node_id: String,
    action: String,
    #[serde(default)]
    distro: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterExecReq {
    command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterInputReq {
    node_id: String,
    event: RemoteInputEvent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileMkdirReq {
    dir: String,
    name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileDeleteReq {
    path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClipboardReq {
    text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PowerReq {
    action: String,
    #[serde(default)]
    enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WolReq {
    mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterPowerReq {
    node_id: String,
    action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsbActionReq {
    action: String,
    #[serde(default)]
    busid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteApiResult {
    pub success: bool,
    pub message: String,
    #[serde(default)]
    pub output: String,
}

#[derive(Clone)]
pub struct ClusterAgent {
    wsl_cli: WslCliService,
    monitor: ResourceMonitor,
    remote_access: RemoteAccessService,
    settings: SettingsService,
    running: Arc<AtomicBool>,
    active_port: Arc<Mutex<u16>>,
    stop_signal: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl ClusterAgent {
    pub fn new(
        wsl_cli: WslCliService,
        monitor: ResourceMonitor,
        remote_access: RemoteAccessService,
        settings: SettingsService,
    ) -> Self {
        Self {
            wsl_cli,
            monitor,
            remote_access,
            settings,
            running: Arc::new(AtomicBool::new(false)),
            active_port: Arc::new(Mutex::new(19480)),
            stop_signal: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn active_port(&self) -> u16 {
        *self.active_port.lock().unwrap()
    }

    pub fn ensure_token(&self) -> String {
        let mut s = self.settings.current();
        if s.cluster_agent_token.trim().len() < 16 {
            s.cluster_agent_token = generate_secure_token();
            let _ = self.settings.save(s.clone());
        }
        s.cluster_agent_token
    }

    pub fn regenerate_token(&self) -> String {
        let mut s = self.settings.current();
        s.cluster_agent_token = generate_secure_token();
        let _ = self.settings.save(s.clone());
        s.cluster_agent_token
    }

    pub fn start(&self, port: u16, configure_firewall: bool) -> (bool, String) {
        let _ = self.ensure_token();
        if self.is_running() && self.active_port() == port {
            return (true, format!("원격 에이전트가 이미 포트 {}에서 실행 중입니다.", port));
        }
        if self.is_running() {
            self.stop(false);
        }

        let listener = match TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => l,
            Err(e) => return (false, format!("에이전트 포트 {} 바인딩 실패: {}", port, e)),
        };
        let _ = listener.set_nonblocking(true);

        if configure_firewall {
            let fw_tcp = format!("WSLManager_Cluster_TCP_{}", port);
            let fw_udp = "WSLManager_Cluster_UDP_Discovery";
            let cmds = vec![
                format!("netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul", fw_tcp),
                format!(
                    "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol=TCP localport={}",
                    fw_tcp, port
                ),
                format!("netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul", fw_udp),
                format!(
                    "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol=UDP localport={}",
                    fw_udp, DISCOVERY_UDP_PORT
                ),
            ];
            let elev = run_elevated_batch(&cmds);
            if elev.user_cancelled {
                drop(listener);
                return (false, "방화벽 개방 UAC가 취소되어 에이전트 시작을 중단했습니다.".to_string());
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        *self.stop_signal.lock().unwrap() = Some(stop_flag.clone());
        *self.active_port.lock().unwrap() = port;
        self.running.store(true, Ordering::Relaxed);

        // HTTP API server loop
        let this = self.clone();
        let http_stop = stop_flag.clone();
        std::thread::spawn(move || {
            while !http_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let agent = this.clone();
                        std::thread::spawn(move || handle_http_connection(agent, stream));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(60));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                }
            }
        });

        // LAN UDP Discovery responder
        let udp_stop = stop_flag.clone();
        let udp_rem = self.remote_access.clone();
        std::thread::spawn(move || {
            let Ok(sock) = UdpSocket::bind(("0.0.0.0", DISCOVERY_UDP_PORT)) else {
                return;
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(300)));
            let mut buf = [0u8; 256];
            while !udp_stop.load(Ordering::Relaxed) {
                if let Ok((n, peer_addr)) = sock.recv_from(&mut buf) {
                    let msg = String::from_utf8_lossy(&buf[..n]);
                    if msg.trim() == DISCOVERY_MAGIC {
                        let st = udp_rem.inspect_status("", 2222);
                        let reply = DiscoveredPeer {
                            hostname: local_hostname(),
                            lan_ip: st.lan_ip,
                            tailscale_ip: st.tailscale_ip,
                            port,
                        };
                        if let Ok(json) = serde_json::to_vec(&reply) {
                            let _ = sock.send_to(&json, peer_addr);
                        }
                    }
                }
            }
        });

        (true, format!("멀티 PC 원격 에이전트 시작 완료 (포트 {}, 토큰 인증 활성화)", port))
    }

    pub fn stop(&self, remove_firewall: bool) -> (bool, String) {
        let port = self.active_port();
        if let Some(flag) = self.stop_signal.lock().unwrap().take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.running.store(false, Ordering::Relaxed);

        if remove_firewall {
            let fw_tcp = format!("WSLManager_Cluster_TCP_{}", port);
            let cmds = vec![
                format!("netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul", fw_tcp),
                "netsh advfirewall firewall delete rule name=\"WSLManager_Cluster_UDP_Discovery\" >nul 2>&1 & verify >nul".to_string(),
            ];
            let _ = run_elevated_batch(&cmds);
        }
        (true, "멀티 PC 원격 에이전트를 중지했습니다.".to_string())
    }

    fn build_local_snapshot(&self) -> NodeStatusSnapshot {
        let s = self.settings.current();
        let distros = self.wsl_cli.get_distros(false);
        let sample = self.monitor.latest();

        let total_vhdx: u64 = distros.iter().map(|d| d.vhdx_size_bytes).sum();
        let disk_vhdx_gb = (total_vhdx as f64 / (1024.0 * 1024.0 * 1024.0) * 10.0).round() / 10.0;
        let host_free_gb = get_drive_free_and_total("C:\\")
            .map(|(free, _)| (free as f64 / (1024.0 * 1024.0 * 1024.0) * 10.0).round() / 10.0)
            .unwrap_or(0.0);

        let default_running = distros
            .iter()
            .find(|d| d.is_running() && d.is_default)
            .or_else(|| distros.iter().find(|d| d.is_running()))
            .map(|d| d.name.clone())
            .unwrap_or_default();

        let (docker_running, docker_total) = if !default_running.is_empty() {
            match self.wsl_cli.get_docker_containers(&default_running) {
                Ok((_, list)) => (list.iter().filter(|c| c.is_running()).count(), list.len()),
                Err(_) => (0, 0),
            }
        } else {
            (0, 0)
        };

        let lan_ip = RemoteAccessService::detect_lan_ip();
        let tailscale_ip = crate::remote_access::quick_tailscale_ip();
        let ssh_user = if !default_running.is_empty() {
            let (ok, out) = self.wsl_cli.run_distro_command(&default_running, "whoami", false);
            if ok { out.trim().to_string() } else { String::new() }
        } else {
            String::new()
        };

        let remote_distros = distros
            .into_iter()
            .map(|d| {
                let is_running = d.is_running();
                RemoteDistroInfo {
                    name: d.name,
                    is_running,
                    is_default: d.is_default,
                    internal_ip: d.internal_ip,
                    vhdx_gb: (d.vhdx_size_bytes as f64 / (1024.0 * 1024.0 * 1024.0) * 10.0).round() / 10.0,
                }
            })
            .collect();

        NodeStatusSnapshot {
            hostname: local_hostname(),
            lan_ip,
            tailscale_ip,
            ssh_port: s.ssh_host_port,
            ssh_user,
            cpu_percent: (sample.cpu_percent * 10.0).round() / 10.0,
            ram_percent: (sample.memory_usage_percent() * 10.0).round() / 10.0,
            ram_used_gb: (sample.memory_used_mb / 1024.0 * 10.0).round() / 10.0,
            ram_limit_gb: (sample.memory_limit_mb / 1024.0 * 10.0).round() / 10.0,
            disk_vhdx_gb,
            host_free_gb,
            distros: remote_distros,
            docker_running,
            docker_total,
            mac_address: detect_primary_mac(),
            keep_awake: s.keep_awake_enabled,
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn handle_http_connection(agent: ClusterAgent, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let Some((method, path, auth_header, content_len, leftover)) = read_http_headers(&mut stream) else {
        return;
    };

    // Serve Web Dashboard SPA shell (no sensitive data in HTML; API calls still strictly require Bearer token!)
    if method == "GET" && (path == "/" || path.starts_with("/?") || path == "/index.html") {
        write_http_html(&mut stream, "200 OK", WEB_UI_HTML);
        return;
    }

    let expected = agent.settings.current().cluster_agent_token;
    let provided = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .unwrap_or("")
        .trim();

    if expected.is_empty() || !constant_time_eq(expected.as_bytes(), provided.as_bytes()) {
        write_http_json(&mut stream, "401 Unauthorized", &RemoteApiResult {
            success: false,
            message: "인증 토큰이 올바르지 않습니다.".to_string(),
            output: String::new(),
        });
        return;
    }

    // Streaming file upload handled before reading body into RAM (up to 512 MB, 64 KB buffer!)
    if method == "POST" && path.starts_with("/api/files/upload") {
        handle_streaming_file_upload(&mut stream, &path, content_len, &leftover);
        return;
    }

    // Regular JSON API body (max 512 KB)
    let body = match read_remaining_body(&mut stream, content_len, leftover, 512 * 1024) {
        Some(b) => b,
        None => {
            write_http_json(&mut stream, "413 Payload Too Large", &RemoteApiResult {
                success: false,
                message: "요청 본문이 너무 큽니다.".to_string(),
                output: String::new(),
            });
            return;
        }
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/api/status") => {
            let snap = agent.build_local_snapshot();
            write_http_json(&mut stream, "200 OK", &snap);
        }
        ("GET", p) if p.starts_with("/api/docker") => {
            let distro = extract_query_param(p, "distro").unwrap_or_default();
            let target = if !distro.is_empty() {
                distro
            } else {
                agent
                    .wsl_cli
                    .get_distros(false)
                    .into_iter()
                    .find(|d| d.is_running())
                    .map(|d| d.name)
                    .unwrap_or_default()
            };
            match agent.wsl_cli.get_docker_containers(&target) {
                Ok((_, list)) => {
                    let mapped: Vec<RemoteDockerInfo> = list
                        .into_iter()
                        .map(|c| {
                            let is_running = c.is_running();
                            RemoteDockerInfo {
                                id: c.id,
                                name: c.name,
                                project: c.project,
                                image: c.image,
                                is_running,
                                state: c.state,
                                ports: c.ports_display,
                                runtime: c.runtime,
                                use_root: c.use_root,
                            }
                        })
                        .collect();
                    write_http_json(&mut stream, "200 OK", &mapped);
                }
                Err(err) => {
                    write_http_json(&mut stream, "500 Internal Server Error", &RemoteApiResult {
                        success: false,
                        message: err,
                        output: String::new(),
                    });
                }
            }
        }
        ("POST", "/api/wsl/action") => {
            let Ok(req) = serde_json::from_str::<WslActionReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 요청 형식".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = match req.action.as_str() {
                "start" => agent.wsl_cli.start_background(&req.distro),
                "terminate" => agent.wsl_cli.terminate_distro(&req.distro),
                "drop_cache" => agent.wsl_cli.drop_cache(&req.distro),
                "drop_cache_all" => {
                    let (ok_c, tot, m) = agent.wsl_cli.drop_cache_all_running();
                    (tot > 0 && ok_c > 0, m)
                }
                "shutdown" => agent.wsl_cli.shutdown_all(),
                _ => (false, "알 수 없는 WSL 명령입니다.".to_string()),
            };
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("POST", "/api/docker/action") => {
            let Ok(req) = serde_json::from_str::<DockerActionReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 Docker 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = agent.wsl_cli.docker_container_action(
                &req.distro,
                &req.runtime,
                req.use_root,
                &req.action,
                &req.id,
                &req.name,
            );
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("POST", "/api/exec") => {
            let Ok(req) = serde_json::from_str::<ExecReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 명령 실행 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let target = if !req.distro.trim().is_empty() {
                req.distro
            } else {
                agent
                    .wsl_cli
                    .get_distros(false)
                    .into_iter()
                    .find(|d| d.is_running() || d.is_default)
                    .map(|d| d.name)
                    .unwrap_or_default()
            };
            let (ok, output) = agent.wsl_cli.run_distro_command(&target, &req.command, req.as_root);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: if ok { format!("[{}] 명령 실행 성공", target) } else { format!("[{}] 명령 오류 종료", target) },
                output,
            });
        }
        ("GET", p) if p.starts_with("/api/ports") => {
            let target = resolve_distro_param(&agent, p);
            match list_listening_ports(&target) {
                Ok(list) => {
                    let mapped: Vec<RemotePortInfo> = list
                        .into_iter()
                        .map(|x| RemotePortInfo {
                            protocol: x.protocol,
                            port: x.port,
                            bind_addr: x.bind_addr,
                            process_name: x.process_name,
                            pid: x.pid,
                        })
                        .collect();
                    write_http_json(&mut stream, "200 OK", &mapped);
                }
                Err(err) => write_http_json(&mut stream, "500 Internal Server Error", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/ports/kill") => {
            let Ok(req) = serde_json::from_str::<KillPortReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = kill_wsl_process(&req.distro, req.pid, req.force);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("GET", p) if p.starts_with("/api/services") => {
            let target = resolve_distro_param(&agent, p);
            match list_systemd_services(&target) {
                Ok(list) => {
                    let mapped: Vec<RemoteServiceInfo> = list
                        .into_iter()
                        .map(|s| RemoteServiceInfo {
                            important: is_important_service(&s.unit),
                            unit: s.unit,
                            active_state: s.active_state,
                            sub_state: s.sub_state,
                            description: s.description,
                        })
                        .collect();
                    write_http_json(&mut stream, "200 OK", &mapped);
                }
                Err(err) => write_http_json(&mut stream, "500 Internal Server Error", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/services/action") => {
            let Ok(req) = serde_json::from_str::<ServiceActionReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 서비스 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = systemd_service_action(&req.distro, &req.unit, &req.action);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("GET", "/api/cluster/statuses") => {
            let mut nodes = agent.settings.get_cluster_nodes();
            let mut handles = Vec::new();
            for n in nodes.clone() {
                handles.push(std::thread::spawn(move || match fetch_node_status(&n) {
                    Ok(snap) => {
                        let mac = if !snap.mac_address.is_empty() {
                            snap.mac_address.clone()
                        } else {
                            n.mac_address.clone()
                        };
                        ClusterNodeWebItem {
                            id: n.id,
                            name: n.name,
                            host: n.host,
                            port: n.port,
                            mac_address: mac,
                            online: true,
                            error: String::new(),
                            snapshot: Some(snap),
                        }
                    }
                    Err(e) => ClusterNodeWebItem {
                        id: n.id,
                        name: n.name,
                        host: n.host,
                        port: n.port,
                        mac_address: n.mac_address,
                        online: false,
                        error: e,
                        snapshot: None,
                    },
                }));
            }
            let mut out = Vec::new();
            let mut mac_updated = false;
            for h in handles {
                if let Ok(item) = h.join() {
                    if !item.mac_address.is_empty() {
                        if let Some(node) = nodes.iter_mut().find(|n| n.id == item.id) {
                            if node.mac_address != item.mac_address {
                                node.mac_address = item.mac_address.clone();
                                mac_updated = true;
                            }
                        }
                    }
                    out.push(item);
                }
            }
            if mac_updated {
                let _ = agent.settings.save_cluster_nodes(nodes);
            }
            write_http_json(&mut stream, "200 OK", &out);
        }
        ("POST", "/api/cluster/action") => {
            let Ok(req) = serde_json::from_str::<ClusterActionReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 클러스터 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let nodes = agent.settings.get_cluster_nodes();
            let targets: Vec<ClusterNode> = if req.node_id == "ALL" {
                nodes
            } else {
                nodes.into_iter().filter(|n| n.id == req.node_id).collect()
            };
            let mut lines = Vec::new();
            for n in targets {
                match send_node_wsl_action(&n, &req.action, &req.distro) {
                    Ok(r) => lines.push(format!("[{}] {}", n.name, r.message)),
                    Err(e) => lines.push(format!("[{}] 실패: {}", n.name, e)),
                }
            }
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: true,
                message: format!("클러스터 제어 완료 ({}건)", lines.len()),
                output: lines.join("\n"),
            });
        }
        ("POST", "/api/cluster/exec") => {
            let Ok(req) = serde_json::from_str::<ClusterExecReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 클러스터 명령 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let nodes = agent.settings.get_cluster_nodes();
            let mut sections = Vec::new();
            for n in nodes {
                match send_node_exec(&n, "", &req.command, false) {
                    Ok(r) => sections.push(format!("=== {} ({}) ===\n{}", n.name, n.host, r.output)),
                    Err(e) => sections.push(format!("=== {} ({}) ===\n오류: {}", n.name, n.host, e)),
                }
            }
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: true,
                message: "전체 PC 명령 실행 완료".to_string(),
                output: sections.join("\n\n"),
            });
        }
        ("GET", "/api/screen/monitors") => {
            let mons = list_monitors();
            write_http_json(&mut stream, "200 OK", &mons);
        }
        ("GET", p) if p.starts_with("/api/screen/frame") => {
            let q: u8 = extract_query_param(p, "q")
                .and_then(|v| v.parse().ok())
                .unwrap_or(60);
            let scale: u8 = extract_query_param(p, "scale")
                .and_then(|v| v.parse().ok())
                .unwrap_or(75);
            let mon = extract_query_param(p, "mon").unwrap_or_default();
            match capture_screen_jpeg_for_monitor(q, scale, &mon) {
                Ok((w, h, jpeg)) => write_http_jpeg(&mut stream, w, h, &jpeg),
                Err(err) => write_http_json(&mut stream, "500 Internal Server Error", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/screen/input") => {
            let Ok(ev) = serde_json::from_str::<RemoteInputEvent>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 입력 이벤트".to_string(),
                    output: String::new(),
                });
                return;
            };
            let _ = inject_remote_input(&ev);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: true,
                message: "ok".to_string(),
                output: String::new(),
            });
        }
        ("GET", "/api/tailremote/status") => {
            let st = inspect_tailremote();
            write_http_json(&mut stream, "200 OK", &st);
        }
        ("POST", "/api/tailremote/launch") => {
            let (ok, msg) = launch_or_open_tailremote();
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("GET", p) if p.starts_with("/api/cluster/screen") => {
            let node_id = extract_query_param(p, "nodeId").unwrap_or_default();
            let q = extract_query_param(p, "q").unwrap_or_else(|| "60".to_string());
            let scale = extract_query_param(p, "scale").unwrap_or_else(|| "75".to_string());
            let mon = extract_query_param(p, "mon").unwrap_or_default();
            let Some(node) = agent.settings.get_cluster_nodes().into_iter().find(|n| n.id == node_id) else {
                write_http_json(&mut stream, "404 Not Found", &RemoteApiResult {
                    success: false,
                    message: "대상 클러스터 PC를 찾을 수 없습니다.".to_string(),
                    output: String::new(),
                });
                return;
            };
            let remote_path = format!("/api/screen/frame?q={}&scale={}&mon={}", q, scale, mon);
            match http_call_bytes(&node, "GET", &remote_path, None, 6) {
                Ok(jpeg) => write_http_jpeg(&mut stream, 0, 0, &jpeg),
                Err(err) => write_http_json(&mut stream, "502 Bad Gateway", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("GET", p) if p.starts_with("/api/cluster/monitors") => {
            let node_id = extract_query_param(p, "nodeId").unwrap_or_default();
            let Some(node) = agent.settings.get_cluster_nodes().into_iter().find(|n| n.id == node_id) else {
                write_http_json(&mut stream, "404 Not Found", &RemoteApiResult {
                    success: false,
                    message: "대상 클러스터 PC를 찾을 수 없습니다.".to_string(),
                    output: String::new(),
                });
                return;
            };
            match http_call(&node, "GET", "/api/screen/monitors", None, 4) {
                Ok(resp) => {
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp.len(),
                            resp
                        )
                        .as_bytes(),
                    );
                }
                Err(err) => write_http_json(&mut stream, "502 Bad Gateway", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/cluster/input") => {
            let Ok(req) = serde_json::from_str::<ClusterInputReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 클러스터 입력 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let Some(node) = agent.settings.get_cluster_nodes().into_iter().find(|n| n.id == req.node_id) else {
                write_http_json(&mut stream, "404 Not Found", &RemoteApiResult {
                    success: false,
                    message: "대상 클러스터 PC를 찾을 수 없습니다.".to_string(),
                    output: String::new(),
                });
                return;
            };
            let ev_json = serde_json::to_string(&req.event).unwrap_or_else(|_| "{}".to_string());
            match http_call(&node, "POST", "/api/screen/input", Some(&ev_json), 4) {
                Ok(_) => write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                    success: true,
                    message: "ok".to_string(),
                    output: String::new(),
                }),
                Err(err) => write_http_json(&mut stream, "502 Bad Gateway", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        // -------- WEB FILE EXPLORER --------
        ("GET", "/api/files/roots") => {
            let roots = list_file_roots(&agent.wsl_cli);
            write_http_json(&mut stream, "200 OK", &roots);
        }
        ("GET", p) if p.starts_with("/api/files/list") => {
            let dir = extract_query_param(p, "path").unwrap_or_default();
            match list_directory_entries(&dir) {
                Ok(payload) => write_http_json(&mut stream, "200 OK", &payload),
                Err(err) => write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("GET", p) if p.starts_with("/api/files/download") => {
            let file_path = extract_query_param(p, "path").unwrap_or_default();
            stream_file_download(&mut stream, &file_path);
        }
        ("POST", "/api/files/mkdir") => {
            let Ok(req) = serde_json::from_str::<FileMkdirReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 폴더 생성 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            match create_directory_safe(&req.dir, &req.name) {
                Ok(msg) => write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                    success: true,
                    message: msg,
                    output: String::new(),
                }),
                Err(err) => write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/files/delete") => {
            let Ok(req) = serde_json::from_str::<FileDeleteReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 삭제 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            match delete_path_safe(&req.path) {
                Ok(msg) => write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                    success: true,
                    message: msg,
                    output: String::new(),
                }),
                Err(err) => write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        // -------- CLIPBOARD SYNC --------
        ("GET", "/api/clipboard") => {
            let txt = get_system_clipboard_text();
            write_http_json(&mut stream, "200 OK", &ClipboardReq { text: txt });
        }
        ("POST", "/api/clipboard") => {
            let Ok(req) = serde_json::from_str::<ClipboardReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 클립보드 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let ok = set_system_clipboard_text(&req.text);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: if ok { "PC 클립보드에 복사했습니다.".to_string() } else { "클립보드 쓰기 실패".to_string() },
                output: String::new(),
            });
        }
        // -------- LIVE LOG TAIL (DOCKER & SYSTEMD) --------
        ("GET", p) if p.starts_with("/api/logs/tail") => {
            let kind = extract_query_param(p, "kind").unwrap_or_else(|| "docker".to_string());
            let distro = resolve_distro_param(&agent, p);
            let target = extract_query_param(p, "target").unwrap_or_default();
            let lines: u32 = extract_query_param(p, "lines")
                .and_then(|v| v.parse().ok())
                .unwrap_or(100)
                .clamp(10, 500);
            let safe_target = target.replace(['\'', '"', ';', '&', '|', '`', '$'], "");
            let cmd = if kind == "systemd" {
                format!("journalctl -u '{}' -n {} --no-pager", safe_target, lines)
            } else {
                format!("docker logs --tail {} '{}' 2>&1", lines, safe_target)
            };
            let (ok, output) = agent.wsl_cli.run_distro_command(&distro, &cmd, true);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: format!("{} 로그 ({}줄)", safe_target, lines),
                output,
            });
        }
        // -------- POWER, KEEP-AWAKE & WOL --------
        ("POST", "/api/power") => {
            let Ok(req) = serde_json::from_str::<PowerReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 전원 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = if req.action == "keep_awake" {
                set_keep_awake(req.enable);
                let mut cur = agent.settings.current();
                cur.keep_awake_enabled = req.enable;
                let _ = agent.settings.save(cur);
                (
                    true,
                    if req.enable {
                        "절전 모드 방지(Keep-Awake)를 켰습니다.".to_string()
                    } else {
                        "절전 모드 방지(Keep-Awake)를 껐습니다.".to_string()
                    },
                )
            } else {
                execute_power_action(&req.action)
            };
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        ("POST", "/api/cluster/wol") => {
            let Ok(req) = serde_json::from_str::<WolReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 WoL 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            match send_wol_magic_packet(&req.mac) {
                Ok(msg) => write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                    success: true,
                    message: msg,
                    output: String::new(),
                }),
                Err(err) => write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: err,
                    output: String::new(),
                }),
            }
        }
        ("POST", "/api/cluster/power") => {
            let Ok(req) = serde_json::from_str::<ClusterPowerReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 클러스터 전원 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let Some(node) = agent.settings.get_cluster_nodes().into_iter().find(|n| n.id == req.node_id) else {
                write_http_json(&mut stream, "404 Not Found", &RemoteApiResult {
                    success: false,
                    message: "대상 PC를 찾을 수 없습니다.".to_string(),
                    output: String::new(),
                });
                return;
            };
            if req.action == "wol" {
                match send_wol_magic_packet(&node.mac_address) {
                    Ok(msg) => write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                        success: true,
                        message: format!("[{}] {}", node.name, msg),
                        output: String::new(),
                    }),
                    Err(err) => write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                        success: false,
                        message: format!("[{}] {}", node.name, err),
                        output: String::new(),
                    }),
                }
            } else {
                let pjson = serde_json::to_string(&PowerReq {
                    action: req.action,
                    enable: false,
                })
                .unwrap_or_default();
                match http_call(&node, "POST", "/api/power", Some(&pjson), 6) {
                    Ok(resp) => {
                        let _ = stream.write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp.len(),
                                resp
                            )
                            .as_bytes(),
                        );
                    }
                    Err(err) => write_http_json(&mut stream, "502 Bad Gateway", &RemoteApiResult {
                        success: false,
                        message: err,
                        output: String::new(),
                    }),
                }
            }
        }
        // -------- USB PASSTHROUGH (usbipd-win) --------
        ("GET", "/api/usb/list") => match list_usb_devices() {
            Ok(list) => write_http_json(&mut stream, "200 OK", &list),
            Err(err) => write_http_json(&mut stream, "500 Internal Server Error", &RemoteApiResult {
                success: false,
                message: err,
                output: String::new(),
            }),
        },
        ("POST", "/api/usb/action") => {
            let Ok(req) = serde_json::from_str::<UsbActionReq>(&body) else {
                write_http_json(&mut stream, "400 Bad Request", &RemoteApiResult {
                    success: false,
                    message: "잘못된 USB 요청".to_string(),
                    output: String::new(),
                });
                return;
            };
            let (ok, msg) = usb_device_action(&req.action, &req.busid);
            write_http_json(&mut stream, "200 OK", &RemoteApiResult {
                success: ok,
                message: msg,
                output: String::new(),
            });
        }
        _ => {
            write_http_json(&mut stream, "404 Not Found", &RemoteApiResult {
                success: false,
                message: "알 수 없는 엔드포인트".to_string(),
                output: String::new(),
            });
        }
    }
}

fn read_http_headers(stream: &mut TcpStream) -> Option<(String, String, String, usize, Vec<u8>)> {
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;

    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&tmp[..n]);
        if raw.len() > 64 * 1024 {
            return None;
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let hdr_text = String::from_utf8_lossy(&raw[..header_end - 4]).to_string();
    let mut lines = hdr_text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut auth = String::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let leftover = raw[header_end..].to_vec();
    Some((method, path, auth, content_len, leftover))
}

fn read_remaining_body(
    stream: &mut TcpStream,
    content_len: usize,
    mut buf: Vec<u8>,
    max_bytes: usize,
) -> Option<String> {
    if content_len > max_bytes {
        return None;
    }
    let mut tmp = [0u8; 4096];
    while buf.len() < content_len {
        let want = (content_len - buf.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..want]).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf.truncate(content_len);
    Some(String::from_utf8_lossy(&buf).to_string())
}

fn handle_streaming_file_upload(
    stream: &mut TcpStream,
    path: &str,
    content_len: usize,
    leftover: &[u8],
) {
    const MAX_UPLOAD: usize = 512 * 1024 * 1024; // 512 MB streaming cap
    if content_len > MAX_UPLOAD {
        write_http_json(stream, "413 Payload Too Large", &RemoteApiResult {
            success: false,
            message: "파일 크기는 최대 512 MB까지 업로드할 수 있습니다.".to_string(),
            output: String::new(),
        });
        return;
    }
    let dir = extract_query_param(path, "dir").unwrap_or_default();
    let name_raw = extract_query_param(path, "name").unwrap_or_default();
    let clean_name = match sanitize_filename(&name_raw) {
        Ok(n) => n,
        Err(e) => {
            write_http_json(stream, "400 Bad Request", &RemoteApiResult {
                success: false,
                message: e,
                output: String::new(),
            });
            return;
        }
    };
    let dest = std::path::Path::new(dir.trim()).join(&clean_name);
    let mut file = match std::fs::File::create(&dest) {
        Ok(f) => f,
        Err(e) => {
            write_http_json(stream, "500 Internal Server Error", &RemoteApiResult {
                success: false,
                message: format!("파일 저장 위치 열기 실패 ({}): {}", dest.to_string_lossy(), e),
                output: String::new(),
            });
            return;
        }
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let mut written = 0usize;
    let init_take = leftover.len().min(content_len);
    if init_take > 0 {
        if let Err(e) = file.write_all(&leftover[..init_take]) {
            write_http_json(stream, "500 Internal Server Error", &RemoteApiResult {
                success: false,
                message: format!("쓰기 오류: {}", e),
                output: String::new(),
            });
            return;
        }
        written += init_take;
    }

    let mut chunk = vec![0u8; 64 * 1024];
    while written < content_len {
        let want = (content_len - written).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                if let Err(e) = file.write_all(&chunk[..n]) {
                    write_http_json(stream, "500 Internal Server Error", &RemoteApiResult {
                        success: false,
                        message: format!("파일 기록 오류: {}", e),
                        output: String::new(),
                    });
                    return;
                }
                written += n;
            }
            Err(e) => {
                write_http_json(stream, "500 Internal Server Error", &RemoteApiResult {
                    success: false,
                    message: format!("업로드 수신 중단: {}", e),
                    output: String::new(),
                });
                return;
            }
        }
    }
    let _ = file.flush();
    write_http_json(stream, "200 OK", &RemoteApiResult {
        success: true,
        message: format!(
            "업로드 완료: {} ({})",
            clean_name,
            crate::models::format_bytes(written as u64)
        ),
        output: String::new(),
    });
}

fn stream_file_download(stream: &mut TcpStream, file_path: &str) {
    let p = std::path::Path::new(file_path.trim());
    let Ok(meta) = std::fs::metadata(p) else {
        write_http_json(stream, "404 Not Found", &RemoteApiResult {
            success: false,
            message: "파일을 찾을 수 없습니다.".to_string(),
            output: String::new(),
        });
        return;
    };
    if meta.is_dir() {
        write_http_json(stream, "400 Bad Request", &RemoteApiResult {
            success: false,
            message: "폴더는 직접 다운로드할 수 없습니다.".to_string(),
            output: String::new(),
        });
        return;
    }
    let Ok(mut file) = std::fs::File::open(p) else {
        write_http_json(stream, "403 Forbidden", &RemoteApiResult {
            success: false,
            message: "파일 읽기 권한이 없습니다.".to_string(),
            output: String::new(),
        });
        return;
    };

    let fname = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin")
        .replace('"', "_");
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{}\"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        meta.len(),
        fname
    );
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&chunk[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.flush();
}

fn resolve_distro_param(agent: &ClusterAgent, path: &str) -> String {
    let distro = extract_query_param(path, "distro").unwrap_or_default();
    if !distro.trim().is_empty() {
        return distro;
    }
    agent
        .wsl_cli
        .get_distros(false)
        .into_iter()
        .find(|d| d.is_running() || d.is_default)
        .map(|d| d.name)
        .unwrap_or_default()
}

fn write_http_jpeg(stream: &mut TcpStream, w: u32, h: u32, jpeg: &[u8]) {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nX-Screen-Width: {}\r\nX-Screen-Height: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        jpeg.len(),
        w,
        h
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(jpeg);
    let _ = stream.flush();
}

fn write_http_html(stream: &mut TcpStream, status: &str, html: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        status,
        html.len(),
        html
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn write_http_json<T: Serialize>(stream: &mut TcpStream, status: &str, payload: &T) {
    let body = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn extract_query_param(path: &str, key: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode_simple(v));
            }
        }
    }
    None
}

fn url_decode_simple(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

// ==================== CONTROLLER CLIENT ====================

pub fn discover_lan_peers() -> Vec<DiscoveredPeer> {
    let mut peers = Vec::new();
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return peers;
    };
    let _ = sock.set_broadcast(true);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

    let target = format!("255.255.255.255:{}", DISCOVERY_UDP_PORT);
    let _ = sock.send_to(DISCOVERY_MAGIC.as_bytes(), &target);
    // Also probe loopback in case user tests on same machine
    let _ = sock.send_to(DISCOVERY_MAGIC.as_bytes(), format!("127.0.0.1:{}", DISCOVERY_UDP_PORT));

    let start = std::time::Instant::now();
    let mut buf = [0u8; 1024];
    while start.elapsed() < Duration::from_millis(900) {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) => {
                if let Ok(peer) = serde_json::from_slice::<DiscoveredPeer>(&buf[..n]) {
                    let dup = peers
                        .iter()
                        .any(|p: &DiscoveredPeer| p.lan_ip == peer.lan_ip && p.port == peer.port);
                    if !dup {
                        peers.push(peer);
                    }
                }
            }
            Err(_) => break,
        }
    }
    peers
}

pub fn fetch_node_status(node: &ClusterNode) -> Result<NodeStatusSnapshot, String> {
    let body = http_call(node, "GET", "/api/status", None, 10)?;
    serde_json::from_str::<NodeStatusSnapshot>(&body).map_err(|e| format!("응답 파싱 오류: {}", e))
}

pub fn fetch_node_docker(node: &ClusterNode, distro: &str) -> Result<Vec<RemoteDockerInfo>, String> {
    let path = if distro.trim().is_empty() {
        "/api/docker".to_string()
    } else {
        format!("/api/docker?distro={}", distro.trim().replace(' ', "%20"))
    };
    let body = http_call(node, "GET", &path, None, 8)?;
    serde_json::from_str::<Vec<RemoteDockerInfo>>(&body).map_err(|e| format!("Docker 파싱 오류: {}", e))
}

pub fn send_node_wsl_action(
    node: &ClusterNode,
    action: &str,
    distro: &str,
) -> Result<RemoteApiResult, String> {
    let req = WslActionReq {
        action: action.to_string(),
        distro: distro.to_string(),
    };
    let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    let body = http_call(node, "POST", "/api/wsl/action", Some(&json), 20)?;
    serde_json::from_str::<RemoteApiResult>(&body).map_err(|e| format!("응답 파싱 오류: {}", e))
}

pub fn send_node_docker_action(
    node: &ClusterNode,
    distro: &str,
    container: &RemoteDockerInfo,
    action: &str,
) -> Result<RemoteApiResult, String> {
    let req = DockerActionReq {
        distro: distro.to_string(),
        runtime: container.runtime.clone(),
        use_root: container.use_root,
        action: action.to_string(),
        id: container.id.clone(),
        name: container.name.clone(),
    };
    let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    let body = http_call(node, "POST", "/api/docker/action", Some(&json), 20)?;
    serde_json::from_str::<RemoteApiResult>(&body).map_err(|e| format!("응답 파싱 오류: {}", e))
}

pub fn send_node_exec(
    node: &ClusterNode,
    distro: &str,
    command: &str,
    as_root: bool,
) -> Result<RemoteApiResult, String> {
    let req = ExecReq {
        distro: distro.to_string(),
        command: command.to_string(),
        as_root,
    };
    let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    let body = http_call(node, "POST", "/api/exec", Some(&json), 30)?;
    serde_json::from_str::<RemoteApiResult>(&body).map_err(|e| format!("응답 파싱 오류: {}", e))
}

pub fn send_node_power_action(
    node: &ClusterNode,
    action: &str,
) -> Result<RemoteApiResult, String> {
    let req = PowerReq {
        action: action.to_string(),
        enable: false,
    };
    let json = serde_json::to_string(&req).map_err(|e| e.to_string())?;
    let body = http_call(node, "POST", "/api/power", Some(&json), 8)?;
    serde_json::from_str::<RemoteApiResult>(&body).map_err(|e| format!("응답 파싱 오류: {}", e))
}

fn http_call_bytes(
    node: &ClusterNode,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    timeout_secs: u64,
) -> Result<Vec<u8>, String> {
    let addr_str = format!("{}:{}", node.host.trim(), node.port);
    let sock_addr: SocketAddr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("주소 해석 실패 ({}): {}", addr_str, e))?
        .next()
        .ok_or_else(|| format!("유효한 주소 없음: {}", addr_str))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3))
        .map_err(|e| format!("연결 실패 ({}): {}", addr_str, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body = json_body.unwrap_or("");
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        method,
        path,
        addr_str,
        node.token.trim(),
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("요청 전송 실패: {}", e))?;
    let _ = stream.flush();

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("응답 수신 실패: {}", e))?;

    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "잘못된 HTTP 응답".to_string())?;
    let hdr = String::from_utf8_lossy(&resp[..pos]);
    let status_line = hdr.lines().next().unwrap_or("");
    if !status_line.contains("200") {
        return Err(format!("원격 화면 오류 ({})", status_line));
    }
    Ok(resp[pos + 4..].to_vec())
}

fn http_call(
    node: &ClusterNode,
    method: &str,
    path: &str,
    json_body: Option<&str>,
    timeout_secs: u64,
) -> Result<String, String> {
    let addr_str = format!("{}:{}", node.host.trim(), node.port);
    let sock_addr: SocketAddr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("주소 해석 실패 ({}): {}", addr_str, e))?
        .next()
        .ok_or_else(|| format!("유효한 주소 없음: {}", addr_str))?;

    let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(3))
        .map_err(|e| format!("연결 실패 ({}): {}", addr_str, e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let body = json_body.unwrap_or("");
    let req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        method,
        path,
        addr_str,
        node.token.trim(),
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("요청 전송 실패: {}", e))?;
    let _ = stream.flush();

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("응답 수신 실패: {}", e))?;

    let text = String::from_utf8_lossy(&resp).to_string();
    let (hdr, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "잘못된 HTTP 응답".to_string())?;
    let status_line = hdr.lines().next().unwrap_or("");
    if status_line.contains("401") {
        return Err("인증 실패 (토큰이 일치하지 않습니다).".to_string());
    }
    if !status_line.contains("200") {
        if let Ok(api_err) = serde_json::from_str::<RemoteApiResult>(resp_body) {
            return Err(api_err.message);
        }
        return Err(format!("원격 서버 오류 ({})", status_line));
    }
    Ok(resp_body.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsl_config::WslConfigService;

    #[test]
    fn pairing_code_roundtrip() {
        let code = build_pairing_code("100.64.0.10", 19480, "0123456789abcdef0123456789abcdef");
        assert_eq!(code, "wslm://100.64.0.10:19480#0123456789abcdef0123456789abcdef");
        let parsed = parse_pairing_code(&code).expect("should parse");
        assert_eq!(parsed.host, "100.64.0.10");
        assert_eq!(parsed.port, 19480);
        assert_eq!(parsed.token, "0123456789abcdef0123456789abcdef");
        assert!(parse_pairing_code("http://bad").is_err());
    }

    #[test]
    fn loopback_agent_auth_and_status() {
        let wsl_cli = WslCliService::new();
        let wsl_cfg = WslConfigService::new();
        let settings = SettingsService::new();
        let monitor = ResourceMonitor::new(wsl_cfg.clone());
        let rem = RemoteAccessService::new(wsl_cli.clone(), wsl_cfg);
        let agent = ClusterAgent::new(wsl_cli, monitor, rem, settings);
        let token = agent.ensure_token();
        let test_port = 19499u16;
        let (ok, msg) = agent.start(test_port, false);
        assert!(ok, "agent start failed: {}", msg);
        std::thread::sleep(Duration::from_millis(120));

        let bad_node = ClusterNode {
            id: "t1".into(),
            name: "bad".into(),
            host: "127.0.0.1".into(),
            port: test_port,
            token: "wrongtoken1234567890".into(),
            mac_address: String::new(),
        };
        let bad_res = fetch_node_status(&bad_node);
        assert!(bad_res.is_err());
        assert!(bad_res.unwrap_err().contains("인증 실패"));

        let good_node = ClusterNode {
            id: "t2".into(),
            name: "good".into(),
            host: "127.0.0.1".into(),
            port: test_port,
            token,
            mac_address: String::new(),
        };
        let snap = fetch_node_status(&good_node).expect("valid token should succeed");
        assert!(!snap.hostname.is_empty());

        // Verify Web UI HTML is served on GET /
        let mut s = TcpStream::connect(("127.0.0.1", test_port)).expect("connect /");
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
        let mut html_resp = String::new();
        s.read_to_string(&mut html_resp).unwrap();
        assert!(html_resp.contains("200 OK"));
        assert!(html_resp.contains("text/html"));
        assert!(html_resp.contains("wsl-manager"));

        // Verify live screen JPEG capture endpoint returns valid JPEG (FF D8)
        let jpeg = http_call_bytes(&good_node, "GET", "/api/screen/frame?q=50&scale=50", None, 6)
            .expect("screen capture should return jpeg");
        assert!(jpeg.len() > 500, "jpeg too small: {}", jpeg.len());
        assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "valid JPEG SOI header");

        // Verify monitors list returns at least 1 monitor
        let mons_json = http_call(&good_node, "GET", "/api/screen/monitors", None, 4)
            .expect("monitors endpoint");
        assert!(mons_json.contains("ALL") || mons_json.contains("모니터"));

        // Verify File Explorer roots + streaming upload + download + delete roundtrip
        let roots_json = http_call(&good_node, "GET", "/api/files/roots", None, 4)
            .expect("file roots endpoint");
        assert!(roots_json.contains("C:\\\\"));

        let tmp_dir = std::env::temp_dir().to_string_lossy().to_string();
        let test_fname = "wslm_test_upload_roundtrip.txt";
        let payload = b"WSLManager v2.2 streaming upload roundtrip ok!";
        let upload_path = format!(
            "/api/files/upload?dir={}&name={}",
            tmp_dir.replace('\\', "%5C").replace(':', "%3A").replace(' ', "%20"),
            test_fname
        );
        let mut up_stream = TcpStream::connect(("127.0.0.1", test_port)).unwrap();
        let up_req = format!(
            "POST {} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            upload_path,
            good_node.token,
            payload.len()
        );
        up_stream.write_all(up_req.as_bytes()).unwrap();
        up_stream.write_all(payload).unwrap();
        up_stream.flush().unwrap();
        let mut up_resp = String::new();
        up_stream.read_to_string(&mut up_resp).unwrap();
        assert!(up_resp.contains("200 OK"), "upload failed: {}", up_resp);

        let full_tmp_file = std::path::Path::new(&tmp_dir).join(test_fname);
        let dl_path = format!(
            "/api/files/download?path={}",
            full_tmp_file
                .to_string_lossy()
                .replace('\\', "%5C")
                .replace(':', "%3A")
                .replace(' ', "%20")
        );
        let dl_bytes = http_call_bytes(&good_node, "GET", &dl_path, None, 4).expect("download ok");
        assert_eq!(dl_bytes, payload);

        let del_body = serde_json::to_string(&FileDeleteReq {
            path: full_tmp_file.to_string_lossy().to_string(),
        })
        .unwrap();
        let del_resp = http_call(&good_node, "POST", "/api/files/delete", Some(&del_body), 4)
            .expect("delete ok");
        assert!(del_resp.contains("삭제 완료"));
        assert!(!full_tmp_file.exists());

        // Verify WoL validation rejects bad MAC
        assert!(send_wol_magic_packet("INVALID-MAC").is_err());

        let _ = agent.stop(false);
    }
}
