use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::models::{AppSettings, ClusterNode, SshProfile};

#[derive(Clone)]
pub struct SettingsService {
    config_path: PathBuf,
    ssh_profiles_path: PathBuf,
    cluster_nodes_path: PathBuf,
    current: Arc<RwLock<AppSettings>>,
    ssh_profiles: Arc<RwLock<Vec<SshProfile>>>,
    cluster_nodes: Arc<RwLock<Vec<ClusterNode>>>,
}

impl SettingsService {
    pub fn new() -> Self {
        let app_data = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
        let dir = PathBuf::from(app_data).join("WSLManager");
        let config_path = dir.join("config.json");
        let ssh_profiles_path = dir.join("ssh_profiles.json");
        let cluster_nodes_path = dir.join("cluster_nodes.json");

        let loaded = Self::load_from_disk(&config_path);
        let profiles = Self::load_ssh_profiles(&ssh_profiles_path);
        let nodes = Self::load_cluster_nodes(&cluster_nodes_path);
        Self {
            config_path,
            ssh_profiles_path,
            cluster_nodes_path,
            current: Arc::new(RwLock::new(loaded)),
            ssh_profiles: Arc::new(RwLock::new(profiles)),
            cluster_nodes: Arc::new(RwLock::new(nodes)),
        }
    }

    pub fn config_path_string(&self) -> String {
        self.config_path.to_string_lossy().to_string()
    }

    pub fn current(&self) -> AppSettings {
        self.current.read().unwrap().clone()
    }

    pub fn save(&self, mut settings: AppSettings) -> Result<(), String> {
        settings.memory_threshold_percent = settings.memory_threshold_percent.clamp(30, 99);
        settings.cleanup_interval_minutes = settings.cleanup_interval_minutes.clamp(1, 1440);
        if settings.ssh_host_port == 0 {
            settings.ssh_host_port = 2222;
        }

        if let Some(parent) = self.config_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let json = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
        let tmp_path = self.config_path.with_extension("json.tmp");
        fs::write(&tmp_path, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp_path, &self.config_path).map_err(|e| e.to_string())?;

        *self.current.write().unwrap() = settings;
        Ok(())
    }

    pub fn get_ssh_profiles(&self) -> Vec<SshProfile> {
        self.ssh_profiles.read().unwrap().clone()
    }

    pub fn save_ssh_profiles(&self, profiles: Vec<SshProfile>) -> Result<(), String> {
        if let Some(parent) = self.ssh_profiles_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&profiles).map_err(|e| e.to_string())?;
        let tmp = self.ssh_profiles_path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.ssh_profiles_path).map_err(|e| e.to_string())?;
        *self.ssh_profiles.write().unwrap() = profiles;
        Ok(())
    }

    pub fn get_cluster_nodes(&self) -> Vec<ClusterNode> {
        self.cluster_nodes.read().unwrap().clone()
    }

    pub fn save_cluster_nodes(&self, nodes: Vec<ClusterNode>) -> Result<(), String> {
        if let Some(parent) = self.cluster_nodes_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let json = serde_json::to_string_pretty(&nodes).map_err(|e| e.to_string())?;
        let tmp = self.cluster_nodes_path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.cluster_nodes_path).map_err(|e| e.to_string())?;
        *self.cluster_nodes.write().unwrap() = nodes;
        Ok(())
    }

    fn load_from_disk(path: &PathBuf) -> AppSettings {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(mut parsed) = serde_json::from_str::<AppSettings>(&text) {
                parsed.memory_threshold_percent = parsed.memory_threshold_percent.clamp(30, 99);
                parsed.cleanup_interval_minutes = parsed.cleanup_interval_minutes.clamp(1, 1440);
                if parsed.ssh_host_port == 0 {
                    parsed.ssh_host_port = 2222;
                }
                return parsed;
            }
        }
        AppSettings::default()
    }

    fn load_ssh_profiles(path: &PathBuf) -> Vec<SshProfile> {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<Vec<SshProfile>>(&text) {
                return parsed;
            }
        }
        Vec::new()
    }

    fn load_cluster_nodes(path: &PathBuf) -> Vec<ClusterNode> {
        if let Ok(text) = fs::read_to_string(path) {
            if let Ok(parsed) = serde_json::from_str::<Vec<ClusterNode>>(&text) {
                return parsed;
            }
        }
        Vec::new()
    }
}
