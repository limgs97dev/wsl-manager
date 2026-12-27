use std::collections::{BTreeSet, HashMap};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::elevation::run_elevated_batch;
use crate::models::{ActivePortProxy, PortMappingRule};
use crate::settings::SettingsService;
use crate::wsl_cli::WslCliService;
use crate::wsl_config::WslConfigService;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone)]
pub struct PortForwardService {
    wsl_cli: WslCliService,
    wsl_config: WslConfigService,
    settings: SettingsService,
    auto_synced_ports: Arc<Mutex<BTreeSet<u16>>>,
    last_synced_ip: Arc<Mutex<String>>,
    stop_flag: Arc<AtomicBool>,
}

impl PortForwardService {
    pub fn new(
        wsl_cli: WslCliService,
        wsl_config: WslConfigService,
        settings: SettingsService,
    ) -> Self {
        Self {
            wsl_cli,
            wsl_config,
            settings,
            auto_synced_ports: Arc::new(Mutex::new(BTreeSet::new())),
            last_synced_ip: Arc::new(Mutex::new(String::new())),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_mirrored_mode(&self) -> bool {
        let (model, _) = self.wsl_config.load();
        model.networking_mode.eq_ignore_ascii_case("mirrored")
    }

    pub fn set_mirrored_mode(&self, enable: bool) -> (bool, String) {
        match self.wsl_config.set_networking_mode(enable) {
            Ok(()) => (
                true,
                if enable {
                    ".wslconfig의 networkingMode=mirrored로 설정했습니다. WSL 재시작 후 적용됩니다.".to_string()
                } else {
                    ".wslconfig의 networkingMode=nat로 변경했습니다. WSL 재시작 후 적용됩니다.".to_string()
                },
            ),
            Err(e) => (false, format!("네트워크 모드 변경 실패: {}", e)),
        }
    }

    pub fn auto_synced_ports(&self) -> Vec<u16> {
        self.auto_synced_ports.lock().unwrap().iter().copied().collect()
    }

    pub fn start_auto_sync_thread<F>(&self, on_status: F)
    where
        F: Fn(String) + Send + 'static,
    {
        let this = self.clone();
        std::thread::spawn(move || {
            while !this.stop_flag.load(Ordering::Relaxed) {
                let s = this.settings.current();
                if s.auto_port_sync_enabled && !s.auto_port_sync_distro.trim().is_empty() && !this.is_mirrored_mode() {
                    let (_, msg) = this.sync_auto_ports_once(&s.auto_port_sync_distro);
                    if msg.contains("완료") || msg.contains("중지") || msg.contains("정리") {
                        on_status(msg);
                    }
                }
                for _ in 0..20 {
                    if this.stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        });
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    pub fn sync_auto_ports_once(&self, distro: &str) -> (bool, String) {
        if distro.trim().is_empty() {
            return (false, "1:1 자동 동기화 대상 배포판을 선택하세요.".to_string());
        }

        let Some(ip) = self.wsl_cli.get_distro_ip(distro) else {
            return self.clear_auto_synced_ports();
        };

        let listening = self.wsl_cli.get_listening_tcp_ports(distro);
        let manual_ports: BTreeSet<u16> = self
            .settings
            .current()
            .port_mapping_rules
            .iter()
            .map(|r| r.listen_port)
            .collect();

        let desired: BTreeSet<u16> = listening
            .into_iter()
            .filter(|p| !manual_ports.contains(p))
            .collect();

        let prev = self.auto_synced_ports.lock().unwrap().clone();
        let last_ip = self.last_synced_ip.lock().unwrap().clone();
        let ip_changed = last_ip != ip;

        let to_add: Vec<u16> = if ip_changed {
            desired.iter().copied().collect()
        } else {
            desired.difference(&prev).copied().collect()
        };
        let to_remove: Vec<u16> = prev.difference(&desired).copied().collect();

        if to_add.is_empty() && to_remove.is_empty() {
            return (
                true,
                format!("1:1 포트 동기화 최신 상태 ({}개 활성, IP: {})", desired.len(), ip),
            );
        }

        let mut cmds = Vec::new();
        for p in &to_remove {
            cmds.push(format!(
                "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={}",
                p
            ));
        }
        for p in &to_add {
            cmds.push(format!(
                "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={} >nul 2>&1 & netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport={} connectaddress={} connectport={}",
                p, p, ip, p
            ));
        }

        let res = run_elevated_batch(&cmds);
        if res.user_cancelled {
            let mut s = self.settings.current();
            s.auto_port_sync_enabled = false;
            let _ = self.settings.save(s);
            return (false, "UAC가 취소되어 NAT 1:1 자동 동기화를 일시 중지했습니다.".to_string());
        }
        if !res.success {
            return (false, res.message);
        }

        *self.auto_synced_ports.lock().unwrap() = desired.clone();
        *self.last_synced_ip.lock().unwrap() = ip.clone();
        (
            true,
            format!(
                "NAT 1:1 동기화 완료: +{} / -{} (활성 {}개, {})",
                to_add.len(),
                to_remove.len(),
                desired.len(),
                ip
            ),
        )
    }

    pub fn clear_auto_synced_ports(&self) -> (bool, String) {
        let to_remove: Vec<u16> = self.auto_synced_ports.lock().unwrap().iter().copied().collect();
        if to_remove.is_empty() {
            return (true, "정리할 자동 동기화 포트가 없습니다.".to_string());
        }
        let cmds: Vec<String> = to_remove
            .iter()
            .map(|p| {
                format!(
                    "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={}",
                    p
                )
            })
            .collect();
        let res = run_elevated_batch(&cmds);
        if res.success {
            self.auto_synced_ports.lock().unwrap().clear();
            (true, format!("자동 동기화된 포트 규칙 {}개를 정리했습니다.", to_remove.len()))
        } else {
            (false, res.message)
        }
    }

    pub fn apply_manual_rules(&self, rules: &mut Vec<PortMappingRule>) -> (bool, String) {
        if rules.is_empty() {
            return (true, "적용할 수동 포트 규칙이 없습니다.".to_string());
        }

        let distros = self.wsl_cli.get_distros(true);
        let mut ip_map: HashMap<String, String> = HashMap::new();
        let mut fallback_ip: Option<String> = None;
        for d in &distros {
            if d.is_running() && d.internal_ip != "-" {
                if fallback_ip.is_none() {
                    fallback_ip = Some(d.internal_ip.clone());
                }
                ip_map.insert(d.name.to_ascii_lowercase(), d.internal_ip.clone());
            }
        }

        let mut cmds = Vec::new();
        for rule in rules.iter_mut() {
            if rule.auto_sync_ip {
                if let Some(ip) = ip_map.get(&rule.distro_name.to_ascii_lowercase()) {
                    rule.connect_address = ip.clone();
                } else if let Some(ref fb) = fallback_ip {
                    rule.connect_address = fb.clone();
                }
            }

            if rule.connect_address.trim().is_empty() {
                return (
                    false,
                    format!("포트 {} 대상 IP가 비어 있습니다. 배포판이 실행 중인지 확인하세요.", rule.listen_port),
                );
            }

            let listen_addr = if rule.listen_address.trim().is_empty() {
                "0.0.0.0"
            } else {
                rule.listen_address.trim()
            };
            let proto = if rule.protocol.eq_ignore_ascii_case("udp") {
                "UDP"
            } else {
                "TCP"
            };
            let fw_name = rule.firewall_rule_name();

            cmds.push(format!(
                "netsh interface portproxy delete v4tov4 listenaddress={} listenport={} >nul 2>&1 & netsh interface portproxy add v4tov4 listenaddress={} listenport={} connectaddress={} connectport={}",
                listen_addr, rule.listen_port, listen_addr, rule.listen_port, rule.connect_address.trim(), rule.connect_port
            ));
            cmds.push(format!(
                "netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul",
                fw_name
            ));
            if rule.allow_firewall {
                cmds.push(format!(
                    "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol={} localport={}",
                    fw_name, proto, rule.listen_port
                ));
            }
        }

        let res = run_elevated_batch(&cmds);
        if res.success {
            let mut s = self.settings.current();
            s.port_mapping_rules = rules.clone();
            let _ = self.settings.save(s);
            (true, format!("포트 매핑 규칙 {}개를 Windows에 적용했습니다.", rules.len()))
        } else {
            (false, res.message)
        }
    }

    pub fn remove_manual_rule(&self, rule: &PortMappingRule) -> (bool, String) {
        let listen_addr = if rule.listen_address.trim().is_empty() {
            "0.0.0.0"
        } else {
            rule.listen_address.trim()
        };
        let cmds = vec![
            format!(
                "netsh interface portproxy delete v4tov4 listenaddress={} listenport={} >nul 2>&1 & verify >nul",
                listen_addr, rule.listen_port
            ),
            format!(
                "netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul",
                rule.firewall_rule_name()
            ),
        ];
        let res = run_elevated_batch(&cmds);
        (res.success, res.message)
    }

    pub fn get_active_windows_proxies(&self) -> Vec<ActivePortProxy> {
        let Ok(out) = Command::new("netsh.exe")
            .args(["interface", "portproxy", "show", "v4tov4"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return Vec::new();
        };

        let text = String::from_utf8_lossy(&out.stdout);
        let mut entries = Vec::new();
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() == 4 {
                if let (Ok(lp), Ok(cp)) = (cols[1].parse::<u16>(), cols[3].parse::<u16>()) {
                    entries.push(ActivePortProxy {
                        listen_address: cols[0].to_string(),
                        listen_port: lp,
                        connect_address: cols[2].to_string(),
                        connect_port: cp,
                    });
                }
            }
        }
        entries
    }
}
