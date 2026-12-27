use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslDistroState {
    Stopped,
    Running,
    Installing,
    Unknown,
}

impl WslDistroState {
    pub fn label(self) -> &'static str {
        match self {
            WslDistroState::Running => "Running",
            WslDistroState::Stopped => "Stopped",
            WslDistroState::Installing => "Installing",
            WslDistroState::Unknown => "Unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WslDistro {
    pub name: String,
    pub state: WslDistroState,
    pub wsl_version: u32,
    pub is_default: bool,
    pub vhdx_path: Option<String>,
    pub vhdx_size_bytes: u64,
    pub linux_used_bytes: u64,
    pub linux_total_bytes: u64,
    pub disk_share_percent: f64,
    pub internal_ip: String,
}

impl WslDistro {
    pub fn is_running(&self) -> bool {
        self.state == WslDistroState::Running
    }

    pub fn drive_label(&self) -> String {
        if let Some(ref p) = self.vhdx_path {
            if p.len() >= 2 && p.as_bytes()[1] == b':' {
                return p[..2].to_string();
            }
        }
        String::new()
    }

    pub fn disk_cell_text(&self) -> String {
        let vhdx = format_bytes(self.vhdx_size_bytes);
        let drv = self.drive_label();
        let prefix = if drv.is_empty() {
            vhdx
        } else {
            format!("{} ({})", vhdx, drv)
        };
        if self.linux_used_bytes > 0 {
            format!("{} / 실사용 {}", prefix, format_bytes(self.linux_used_bytes))
        } else {
            prefix
        }
    }

    pub fn tray_display_name(&self) -> String {
        let dot = if self.is_running() { "●" } else { "○" };
        let star = if self.is_default { " *" } else { "" };
        format!("{} [{}] {}{}", dot, self.state.label(), self.name, star)
    }
}

#[derive(Debug, Clone)]
pub struct OnlineWslDistro {
    pub name: String,
    pub friendly_name: String,
}

impl OnlineWslDistro {
    pub fn display_name(&self) -> String {
        if self.name.eq_ignore_ascii_case(&self.friendly_name) {
            self.name.clone()
        } else {
            format!("{} — {}", self.name, self.friendly_name)
        }
    }
}

#[derive(Debug, Clone)]
pub struct WslConfigModel {
    pub memory: String,
    pub processors: u32,
    pub swap: String,
    pub auto_memory_reclaim: String,
    pub networking_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PortMappingRule {
    #[serde(default = "default_id")]
    pub id: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default = "default_listen_addr")]
    pub listen_address: String,
    #[serde(default = "default_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub connect_address: String,
    #[serde(default = "default_port")]
    pub connect_port: u16,
    #[serde(default)]
    pub distro_name: String,
    #[serde(default = "default_true")]
    pub auto_sync_ip: bool,
    #[serde(default = "default_true")]
    pub allow_firewall: bool,
    #[serde(default)]
    pub is_auto_synced: bool,
}

impl PortMappingRule {
    pub fn firewall_rule_name(&self) -> String {
        format!(
            "WSLManager_Port_{}_{}",
            self.protocol.to_ascii_uppercase(),
            self.listen_port
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AppSettings {
    #[serde(default)]
    pub run_at_startup: bool,
    #[serde(default = "default_true")]
    pub start_minimized_on_boot: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default)]
    pub minimize_to_tray_on_minimize: bool,
    #[serde(default = "default_true")]
    pub tray_notifications_enabled: bool,
    #[serde(default)]
    pub auto_start_distros: Vec<String>,
    #[serde(default)]
    pub auto_cache_cleanup_enabled: bool,
    #[serde(default = "default_threshold")]
    pub memory_threshold_percent: u32,
    #[serde(default = "default_interval")]
    pub cleanup_interval_minutes: u32,
    #[serde(default)]
    pub auto_port_sync_enabled: bool,
    #[serde(default)]
    pub auto_port_sync_distro: String,
    #[serde(default)]
    pub port_mapping_rules: Vec<PortMappingRule>,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default)]
    pub ssh_host_distro: String,
    #[serde(default = "default_ssh_host_port")]
    pub ssh_host_port: u16,
    #[serde(default)]
    pub ssh_host_auto_sync: bool,
    #[serde(default)]
    pub cluster_agent_enabled: bool,
    #[serde(default = "default_cluster_port")]
    pub cluster_agent_port: u16,
    #[serde(default)]
    pub cluster_agent_token: String,
    #[serde(default)]
    pub keep_awake_enabled: bool,
    #[serde(default = "default_low_disk_gb")]
    pub low_disk_warn_gb: u32,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub auto_backup_enabled: bool,
    #[serde(default)]
    pub auto_backup_distro: String,
    #[serde(default)]
    pub auto_backup_dir: String,
    #[serde(default = "default_backup_hours")]
    pub auto_backup_interval_hours: u32,
    #[serde(default = "default_backup_keep")]
    pub auto_backup_keep_count: u32,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            run_at_startup: false,
            start_minimized_on_boot: true,
            minimize_to_tray_on_close: true,
            minimize_to_tray_on_minimize: false,
            tray_notifications_enabled: true,
            auto_start_distros: Vec::new(),
            auto_cache_cleanup_enabled: false,
            memory_threshold_percent: 80,
            cleanup_interval_minutes: 30,
            auto_port_sync_enabled: false,
            auto_port_sync_distro: String::new(),
            port_mapping_rules: Vec::new(),
            theme_mode: default_theme_mode(),
            ssh_host_distro: String::new(),
            ssh_host_port: default_ssh_host_port(),
            ssh_host_auto_sync: false,
            cluster_agent_enabled: false,
            cluster_agent_port: default_cluster_port(),
            cluster_agent_token: String::new(),
            keep_awake_enabled: false,
            low_disk_warn_gb: default_low_disk_gb(),
            webhook_url: String::new(),
            auto_backup_enabled: false,
            auto_backup_distro: String::new(),
            auto_backup_dir: String::new(),
            auto_backup_interval_hours: default_backup_hours(),
            auto_backup_keep_count: default_backup_keep(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterNode {
    #[serde(default = "default_id")]
    pub id: String,
    pub name: String,
    pub host: String,
    #[serde(default = "default_cluster_port")]
    pub port: u16,
    pub token: String,
    #[serde(default)]
    pub mac_address: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshProfile {
    #[serde(default = "default_id")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub key_path: String,
    #[serde(default)]
    pub initial_path: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ResourceSample {
    pub cpu_percent: f64,
    pub memory_used_mb: f64,
    pub memory_limit_mb: f64,
    pub is_vmmem_running: bool,
}

impl ResourceSample {
    pub fn memory_usage_percent(&self) -> f64 {
        if self.memory_limit_mb > 0.0 {
            (self.memory_used_mb / self.memory_limit_mb * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActivePortProxy {
    pub listen_address: String,
    pub listen_port: u16,
    pub connect_address: String,
    pub connect_port: u16,
}

#[derive(Debug, Clone)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub project: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports_display: String,
    pub primary_host_port: Option<u16>,
    pub runtime: String,
    pub use_root: bool,
    pub stats_text: String,
}

impl DockerContainer {
    pub fn is_running(&self) -> bool {
        self.state.eq_ignore_ascii_case("running")
    }
}

#[derive(Debug, Clone)]
pub struct ListeningPortInfo {
    pub protocol: String,
    pub port: u16,
    pub bind_addr: String,
    pub process_name: String,
    pub pid: u32,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SystemdServiceInfo {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct StackItem {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub check_cmd: &'static str,
    pub install_script: &'static str,
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "-".to_string();
    }
    const SUFFIXES: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < SUFFIXES.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{:.1} {}", val, SUFFIXES[idx])
    } else {
        format!("{:.2} {}", val, SUFFIXES[idx])
    }
}

pub fn default_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}", nanos)
}
fn default_protocol() -> String { "tcp".to_string() }
fn default_listen_addr() -> String { "0.0.0.0".to_string() }
fn default_port() -> u16 { 8080 }
fn default_ssh_port() -> u16 { 22 }
fn default_ssh_host_port() -> u16 { 2222 }
fn default_cluster_port() -> u16 { 19480 }
fn default_low_disk_gb() -> u32 { 10 }
fn default_backup_hours() -> u32 { 168 }
fn default_backup_keep() -> u32 { 3 }
fn default_true() -> bool { true }
fn default_threshold() -> u32 { 80 }
fn default_interval() -> u32 { 30 }
fn default_theme_mode() -> String { "dark".to_string() }
