use std::net::UdpSocket;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use crate::elevation::run_elevated_batch;
use crate::models::{default_id, SshProfile};
use crate::wsl_cli::WslCliService;
use crate::wsl_config::WslConfigService;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct RemoteAccessStatus {
    pub lan_ip: String,
    pub distro: String,
    pub wsl_user: String,
    pub wsl_ip: String,
    pub wsl_sshd_installed: bool,
    pub wsl_sshd_running: bool,
    pub wsl_ssh_port: u16,
    pub is_mirrored: bool,
    pub windows_fw_open: bool,
    pub windows_portproxy_ok: bool,
    pub win_sshd_status: String,
    pub win_user: String,
    pub tailscale_installed: bool,
    pub tailscale_connected: bool,
    pub tailscale_ip: String,
    pub tailscale_dns: String,
}

impl RemoteAccessStatus {
    pub fn ssh_command(&self) -> String {
        let user = if self.wsl_user.is_empty() { "ubuntu" } else { &self.wsl_user };
        if self.wsl_ssh_port == 22 {
            format!("ssh {}@{}", user, self.lan_ip)
        } else {
            format!("ssh {}@{} -p {}", user, self.lan_ip, self.wsl_ssh_port)
        }
    }

    pub fn sftp_command(&self) -> String {
        let user = if self.wsl_user.is_empty() { "ubuntu" } else { &self.wsl_user };
        if self.wsl_ssh_port == 22 {
            format!("sftp {}@{}", user, self.lan_ip)
        } else {
            format!("sftp -P {} {}@{}", self.wsl_ssh_port, user, self.lan_ip)
        }
    }

    pub fn tailscale_ssh_command(&self) -> String {
        if self.tailscale_ip.is_empty() {
            return String::new();
        }
        let user = if self.wsl_user.is_empty() { "ubuntu" } else { &self.wsl_user };
        if self.wsl_ssh_port == 22 {
            format!("ssh {}@{}", user, self.tailscale_ip)
        } else {
            format!("ssh {}@{} -p {}", user, self.tailscale_ip, self.wsl_ssh_port)
        }
    }

    pub fn tailscale_sftp_command(&self) -> String {
        if self.tailscale_ip.is_empty() {
            return String::new();
        }
        let user = if self.wsl_user.is_empty() { "ubuntu" } else { &self.wsl_user };
        if self.wsl_ssh_port == 22 {
            format!("sftp {}@{}", user, self.tailscale_ip)
        } else {
            format!("sftp -P {} {}@{}", self.wsl_ssh_port, user, self.tailscale_ip)
        }
    }

    pub fn win_ssh_command(&self) -> String {
        format!("ssh {}@{}", self.win_user, self.lan_ip)
    }
}

#[derive(Clone)]
pub struct RemoteAccessService {
    wsl_cli: WslCliService,
    wsl_config: WslConfigService,
}

impl RemoteAccessService {
    pub fn new(wsl_cli: WslCliService, wsl_config: WslConfigService) -> Self {
        Self { wsl_cli, wsl_config }
    }

    pub fn detect_lan_ip() -> String {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect("8.8.8.8:80").is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    let ip = addr.ip().to_string();
                    if !ip.starts_with("127.") && ip != "0.0.0.0" {
                        return ip;
                    }
                }
            }
        }
        // Fallback: parse ipconfig
        if let Ok(out) = Command::new("ipconfig.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains("IPv4") || line.contains("192.168.") || line.contains("10.") {
                    if let Some((_, rhs)) = line.split_once(':') {
                        let ip = rhs.trim().trim_end_matches("(Preferred)").trim();
                        if ip.parse::<std::net::Ipv4Addr>().is_ok()
                            && !ip.starts_with("127.")
                            && !ip.starts_with("169.254.")
                            && !ip.starts_with("172.")
                        {
                            return ip.to_string();
                        }
                    }
                }
            }
        }
        "127.0.0.1".to_string()
    }

    pub fn inspect_status(&self, distro: &str, port: u16) -> RemoteAccessStatus {
        let lan_ip = Self::detect_lan_ip();
        let win_user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        let (cfg_model, _) = self.wsl_config.load();
        let is_mirrored = cfg_model.networking_mode.eq_ignore_ascii_case("mirrored");
        let win_sshd_status = query_windows_sshd_status();

        let (wsl_user, wsl_ip, wsl_sshd_installed, wsl_sshd_running) = if !distro.trim().is_empty() {
            let user = run_wsl_out(&["-d", distro, "--", "whoami"])
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let ip = self.wsl_cli.get_distro_ip(distro).unwrap_or_else(|| "-".to_string());
            let probe = run_wsl_out(&[
                "-d",
                distro,
                "-u",
                "root",
                "--",
                "sh",
                "-c",
                &format!(
                    "if [ -x /usr/sbin/sshd ]; then echo INSTALLED=1; else echo INSTALLED=0; fi; \
                     if (pgrep -x sshd >/dev/null 2>&1 || ss -tlnH 2>/dev/null | grep -q ':{}\\b'); then echo RUNNING=1; else echo RUNNING=0; fi",
                    port
                ),
            ])
            .unwrap_or_default();
            let installed = probe.contains("INSTALLED=1");
            let running = probe.contains("RUNNING=1");
            (user, ip, installed, running)
        } else {
            (String::new(), "-".to_string(), false, false)
        };

        let fw_name = format!("WSLManager_WSL_SSH_{}", port);
        let windows_fw_open = check_firewall_rule_exists(&fw_name);
        let windows_portproxy_ok = if is_mirrored {
            true
        } else {
            check_portproxy_exists(port, &wsl_ip)
        };
        let (ts_installed, ts_connected, ts_ip, ts_dns) = inspect_tailscale();

        RemoteAccessStatus {
            lan_ip,
            distro: distro.to_string(),
            wsl_user,
            wsl_ip,
            wsl_sshd_installed,
            wsl_sshd_running,
            wsl_ssh_port: port,
            is_mirrored,
            windows_fw_open,
            windows_portproxy_ok,
            win_sshd_status,
            win_user,
            tailscale_installed: ts_installed,
            tailscale_connected: ts_connected,
            tailscale_ip: ts_ip,
            tailscale_dns: ts_dns,
        }
    }

    /// One-click Tailscale action: installs via winget if missing, or runs `tailscale up` to connect/login.
    pub fn setup_or_connect_tailscale(&self) -> (bool, String) {
        if let Some(ts_exe) = find_tailscale_exe() {
            let cmd = format!("\"{}\" up", ts_exe);
            launch_cmd_pause(&cmd);
            (
                true,
                "Tailscale 연결(tailscale up) 창을 열었습니다. 브라우저 로그인 후 [상태 점검]을 누르세요.".to_string(),
            )
        } else {
            let cmd = "winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements";
            launch_cmd_pause(cmd);
            (
                true,
                "Tailscale 설치 창(winget)을 열었습니다. 설치 및 로그인 후 [상태 점검]을 누르세요.".to_string(),
            )
        }
    }

    /// One-click setup: installs & configures openssh-server + internal-sftp inside WSL,
    /// starts sshd, opens Windows Firewall, and configures NAT portproxy (when needed).
    pub fn setup_wsl_ssh_sftp(
        &self,
        distro: &str,
        port: u16,
        allow_password: bool,
    ) -> (bool, String) {
        if distro.trim().is_empty() {
            return (false, "대상 WSL 배포판을 선택하세요.".to_string());
        }
        if port == 0 {
            return (false, "유효한 SSH 포트 번호(1~65535)를 입력하세요.".to_string());
        }

        let pw_auth = if allow_password { "yes" } else { "no" };
        let setup_script = format!(
            r#"set -e
if [ ! -x /usr/sbin/sshd ]; then
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q openssh-server
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q openssh-server
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm openssh
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache openssh
  else
    echo "지원하지 않는 패키지 관리자입니다. openssh-server를 수동 설치하세요." >&2
    exit 1
  fi
fi

mkdir -p /run/sshd /etc/ssh/sshd_config.d
ssh-keygen -A >/dev/null 2>&1 || true

if ! grep -qiE '^\s*Include\s+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null; then
  sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config 2>/dev/null || true
fi

cat <<'EOF' > /etc/ssh/sshd_config.d/99-wslmanager.conf
Port {port}
ListenAddress 0.0.0.0
PasswordAuthentication {pw_auth}
PubkeyAuthentication yes
PermitRootLogin prohibit-password
EOF

if ! grep -qiE '^\s*Subsystem\s+sftp' /etc/ssh/sshd_config 2>/dev/null; then
  echo 'Subsystem sftp internal-sftp' >> /etc/ssh/sshd_config.d/99-wslmanager.conf
fi

# Remove cloud-init override that disables password auth on Ubuntu 24.04+
if [ -f /etc/ssh/sshd_config.d/50-cloud-init.conf ] && [ "{pw_auth}" = "yes" ]; then
  sed -i 's/PasswordAuthentication no/PasswordAuthentication yes/g' /etc/ssh/sshd_config.d/50-cloud-init.conf 2>/dev/null || true
fi

/usr/sbin/sshd -t

if pidof systemd >/dev/null 2>&1; then
  systemctl enable ssh 2>/dev/null || systemctl enable sshd 2>/dev/null || true
  systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
else
  service ssh restart 2>/dev/null || service sshd restart 2>/dev/null || (pkill -x sshd 2>/dev/null || true; /usr/sbin/sshd)
fi
echo "WSL_SSH_READY"
"#,
            port = port,
            pw_auth = pw_auth
        );

        let (ok, stdout, stderr) = run_wsl_cmd(&["-d", distro, "-u", "root", "--", "sh", "-c", &setup_script]);
        if !ok && !stdout.contains("WSL_SSH_READY") {
            let err = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return (false, format!("WSL OpenSSH 설정 실패: {}", err));
        }

        // Now configure Windows Firewall + NAT portproxy in one single UAC batch
        let (cfg_model, _) = self.wsl_config.load();
        let is_mirrored = cfg_model.networking_mode.eq_ignore_ascii_case("mirrored");
        let wsl_ip = self.wsl_cli.get_distro_ip(distro).unwrap_or_default();
        let fw_name = format!("WSLManager_WSL_SSH_{}", port);

        let mut cmds = vec![
            format!("netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul", fw_name),
            format!(
                "netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow protocol=TCP localport={}",
                fw_name, port
            ),
        ];

        if !is_mirrored && !wsl_ip.is_empty() {
            cmds.push(format!(
                "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={} >nul 2>&1 & netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport={} connectaddress={} connectport={}",
                port, port, wsl_ip, port
            ));
        } else if is_mirrored {
            // Remove stale portproxy if switched to mirrored
            cmds.push(format!(
                "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={} >nul 2>&1 & verify >nul",
                port
            ));
        }

        let elev = run_elevated_batch(&cmds);
        if elev.user_cancelled {
            return (
                false,
                "WSL 내 SSH 서버는 시작되었으나 Windows 방화벽/포트포워딩 UAC가 취소되었습니다.".to_string(),
            );
        }
        if !elev.success {
            return (false, format!("Windows 방화벽/포트 설정 실패: {}", elev.message));
        }

        let lan_ip = Self::detect_lan_ip();
        let user = run_wsl_out(&["-d", distro, "--", "whoami"])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ubuntu".to_string());
        let mode = if is_mirrored { "Mirrored" } else { "NAT 포워딩" };
        (
            true,
            format!(
                "SSH/SFTP 원격 접속 준비 완료 ({})! 다른 PC에서: ssh {}@{} -p {}",
                mode, user, lan_ip, port
            ),
        )
    }

    pub fn disable_wsl_ssh_sftp(&self, distro: &str, port: u16) -> (bool, String) {
        if !distro.trim().is_empty() {
            let _ = run_wsl_cmd(&[
                "-d",
                distro,
                "-u",
                "root",
                "--",
                "sh",
                "-c",
                "systemctl stop ssh 2>/dev/null || systemctl stop sshd 2>/dev/null || service ssh stop 2>/dev/null || service sshd stop 2>/dev/null || pkill -x sshd 2>/dev/null || true",
            ]);
        }
        let fw_name = format!("WSLManager_WSL_SSH_{}", port);
        let cmds = vec![
            format!("netsh advfirewall firewall delete rule name=\"{}\" >nul 2>&1 & verify >nul", fw_name),
            format!("netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport={} >nul 2>&1 & verify >nul", port),
        ];
        let elev = run_elevated_batch(&cmds);
        if elev.user_cancelled {
            return (false, "WSL sshd는 중지했으나 Windows 방화벽 제거 UAC가 취소되었습니다.".to_string());
        }
        (
            true,
            format!("'{}' SSH/SFTP 서버를 중지하고 포트 {} 방화벽을 닫았습니다.", distro, port),
        )
    }

    pub fn add_wsl_authorized_key(&self, distro: &str, pub_key_raw: &str) -> (bool, String) {
        let key = pub_key_raw.trim();
        if distro.trim().is_empty() {
            return (false, "대상 배포판을 선택하세요.".to_string());
        }
        if !(key.starts_with("ssh-") || key.starts_with("ecdsa-") || key.starts_with("sk-")) {
            return (false, "올바른 SSH 공개키(ssh-ed25519 / ssh-rsa 등)가 아닙니다.".to_string());
        }
        let safe_key = key.replace('\'', "'\"'\"'");
        let script = format!(
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && \
             if ! grep -Fq '{k}' ~/.ssh/authorized_keys; then printf '%s\\n' '{k}' >> ~/.ssh/authorized_keys; fi",
            k = safe_key
        );
        let (ok, stdout, stderr) = run_wsl_cmd(&["-d", distro, "--", "sh", "-c", &script]);
        if ok {
            (true, format!("'{}'의 ~/.ssh/authorized_keys에 공개키를 등록했습니다.", distro))
        } else {
            let err = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            (false, format!("공개키 등록 실패: {}", err))
        }
    }

    /// Installs (if missing) & starts Windows native OpenSSH Server (port 22) + Firewall.
    pub fn enable_windows_openssh(&self) -> (bool, String) {
        let ps_cmd = "powershell -NoProfile -ExecutionPolicy Bypass -Command \"\
            $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'; \
            if ($cap -and $cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name $cap.Name | Out-Null }; \
            Set-Service -Name sshd -StartupType Automatic; \
            Start-Service sshd; \
            if (-not (Get-NetFirewallRule -Name 'WSLManager_Win_SSH_22' -ErrorAction SilentlyContinue)) { \
                New-NetFirewallRule -Name 'WSLManager_Win_SSH_22' -DisplayName 'WSLManager Windows OpenSSH (TCP 22)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null \
            }\"";
        let elev = run_elevated_batch(&[ps_cmd.to_string()]);
        if elev.user_cancelled {
            return (false, "UAC가 취소되어 Windows OpenSSH 서버 설정을 중단했습니다.".to_string());
        }
        if !elev.success {
            return (false, format!("Windows OpenSSH 설정 실패: {}", elev.message));
        }
        let lan = Self::detect_lan_ip();
        let user = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_string());
        (
            true,
            format!("Windows OpenSSH 서버(포트 22) 활성화 완료! 접속: ssh {}@{}", user, lan),
        )
    }

    pub fn disable_windows_openssh(&self) -> (bool, String) {
        let cmds = vec![
            "sc stop sshd >nul 2>&1 & verify >nul".to_string(),
            "sc config sshd start= demand >nul 2>&1 & verify >nul".to_string(),
            "netsh advfirewall firewall delete rule name=\"WSLManager Windows OpenSSH (TCP 22)\" >nul 2>&1 & verify >nul".to_string(),
        ];
        let elev = run_elevated_batch(&cmds);
        if elev.user_cancelled {
            return (false, "UAC가 취소되었습니다.".to_string());
        }
        (true, "Windows OpenSSH 서버를 중지하고 포트 22 방화벽을 닫았습니다.".to_string())
    }
}

// -------- Outgoing SSH / SFTP / SCP Client (Zero-RAM native Windows tools) --------

pub fn open_ssh_client(profile: &SshProfile) -> bool {
    let target = format!("{}@{}", profile.username.trim(), profile.host.trim());
    let port_str = profile.port.to_string();
    let mut ssh_args = vec!["ssh.exe".to_string(), "-p".to_string(), port_str];
    if !profile.key_path.trim().is_empty() {
        ssh_args.push("-i".to_string());
        ssh_args.push(expand_tilde(profile.key_path.trim()));
    }
    ssh_args.push(target);
    launch_in_terminal(&ssh_args)
}

pub fn open_sftp_client(profile: &SshProfile) -> bool {
    let target = format!("{}@{}", profile.username.trim(), profile.host.trim());
    let port_str = profile.port.to_string();
    let mut sftp_args = vec!["sftp.exe".to_string(), "-P".to_string(), port_str];
    if !profile.key_path.trim().is_empty() {
        sftp_args.push("-i".to_string());
        sftp_args.push(expand_tilde(profile.key_path.trim()));
    }
    sftp_args.push(target);
    launch_in_terminal(&sftp_args)
}

pub fn run_scp_upload(profile: &SshProfile, local_file: &str, remote_dir: &str) -> bool {
    let dir = if remote_dir.trim().is_empty() { "~/" } else { remote_dir.trim() };
    let dest = format!("{}@{}:{}", profile.username.trim(), profile.host.trim(), dir);
    let port_str = profile.port.to_string();
    let mut cmd = format!("scp -P {} ", port_str);
    if !profile.key_path.trim().is_empty() {
        cmd.push_str(&format!("-i \"{}\" ", expand_tilde(profile.key_path.trim())));
    }
    cmd.push_str(&format!("\"{}\" \"{}\"", local_file, dest));
    launch_cmd_pause(&cmd)
}

pub fn run_scp_download(profile: &SshProfile, remote_path: &str, local_dir: &str) -> bool {
    let src = format!("{}@{}:{}", profile.username.trim(), profile.host.trim(), remote_path.trim());
    let port_str = profile.port.to_string();
    let mut cmd = format!("scp -P {} ", port_str);
    if !profile.key_path.trim().is_empty() {
        cmd.push_str(&format!("-i \"{}\" ", expand_tilde(profile.key_path.trim())));
    }
    cmd.push_str(&format!("\"{}\" \"{}\"", src, local_dir));
    launch_cmd_pause(&cmd)
}

pub fn import_ssh_config_profiles() -> Vec<SshProfile> {
    let home = std::env::var("USERPROFILE").unwrap_or_default();
    let cfg_path = Path::new(&home).join(".ssh").join("config");
    let Ok(raw) = std::fs::read_to_string(&cfg_path) else {
        return Vec::new();
    };

    let mut profiles = Vec::new();
    let mut current: Option<SshProfile> = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let val = parts.next().unwrap_or("").trim().trim_matches('"').to_string();
        if val.is_empty() {
            continue;
        }

        if key == "host" {
            if let Some(p) = current.take() {
                if !p.host.is_empty() {
                    profiles.push(p);
                }
            }
            if val.contains('*') || val.contains('?') {
                continue;
            }
            let alias = val.split_whitespace().next().unwrap_or(&val).to_string();
            current = Some(SshProfile {
                id: format!("cfg_{}", default_id()),
                name: alias.clone(),
                group: "SSH Config".to_string(),
                host: alias,
                port: 22,
                username: "root".to_string(),
                key_path: String::new(),
                initial_path: String::new(),
            });
        } else if let Some(ref mut p) = current {
            match key.as_str() {
                "hostname" => p.host = val,
                "port" => {
                    if let Ok(port) = val.parse::<u16>() {
                        p.port = port;
                    }
                }
                "user" => p.username = val,
                "identityfile" => p.key_path = expand_tilde(&val),
                _ => {}
            }
        }
    }

    if let Some(p) = current {
        if !p.host.is_empty() {
            profiles.push(p);
        }
    }
    profiles
}

fn launch_in_terminal(args: &[String]) -> bool {
    let mut wt_args = vec!["-w".to_string(), "0".to_string(), "new-tab".to_string()];
    wt_args.extend(args.iter().cloned());
    if Command::new("wt.exe").args(&wt_args).spawn().is_ok() {
        return true;
    }
    if let Some((exe, rest)) = args.split_first() {
        return Command::new(exe).args(rest).spawn().is_ok();
    }
    false
}

fn launch_cmd_pause(cmd_line: &str) -> bool {
    let full = format!("{} & echo. & pause", cmd_line);
    if Command::new("wt.exe")
        .args(["-w", "0", "new-tab", "cmd.exe", "/c", &full])
        .spawn()
        .is_ok()
    {
        return true;
    }
    Command::new("cmd.exe").args(["/c", "start", "cmd.exe", "/k", cmd_line]).spawn().is_ok()
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        let home = std::env::var("USERPROFILE").unwrap_or_default();
        return format!("{}\\{}", home.trim_end_matches('\\'), rest.replace('/', "\\"));
    }
    path.to_string()
}

fn run_wsl_cmd(args: &[&str]) -> (bool, String, String) {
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

fn run_wsl_out(args: &[&str]) -> Option<String> {
    let (ok, stdout, _) = run_wsl_cmd(args);
    if ok { Some(stdout) } else { None }
}

fn query_windows_sshd_status() -> String {
    let Ok(out) = Command::new("sc.exe")
        .args(["query", "sshd"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return "확인 불가".to_string();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("RUNNING") {
        "실행 중 (포트 22)".to_string()
    } else if text.contains("STOPPED") {
        "중지됨".to_string()
    } else {
        "미설치".to_string()
    }
}

fn check_firewall_rule_exists(name: &str) -> bool {
    let Ok(out) = Command::new("netsh.exe")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={}", name)])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    out.status.success()
}

fn check_portproxy_exists(port: u16, wsl_ip: &str) -> bool {
    let Ok(out) = Command::new("netsh.exe")
        .args(["interface", "portproxy", "show", "v4tov4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let p_str = port.to_string();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() == 4 && cols[1] == p_str {
            if wsl_ip.is_empty() || wsl_ip == "-" || cols[2] == wsl_ip {
                return true;
            }
        }
    }
    false
}

pub fn quick_tailscale_ip() -> String {
    let Some(exe) = find_tailscale_exe() else {
        return String::new();
    };
    if let Ok(out) = Command::new(&exe)
        .args(["ip", "-4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let candidate = line.trim();
                if candidate.parse::<std::net::Ipv4Addr>().is_ok() {
                    return candidate.to_string();
                }
            }
        }
    }
    String::new()
}

fn find_tailscale_exe() -> Option<String> {
    let candidates = [
        r"C:\Program Files\Tailscale\tailscale.exe",
        r"C:\Program Files (x86)\Tailscale\tailscale.exe",
    ];
    for c in candidates {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    if let Ok(out) = Command::new("where.exe")
        .arg("tailscale.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            if let Some(first) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let t = first.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn inspect_tailscale() -> (bool, bool, String, String) {
    let Some(exe) = find_tailscale_exe() else {
        return (false, false, String::new(), String::new());
    };
    let ip_out = Command::new(&exe)
        .args(["ip", "-4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let mut ip = String::new();
    if let Ok(out) = ip_out {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let candidate = line.trim();
                if candidate.parse::<std::net::Ipv4Addr>().is_ok() {
                    ip = candidate.to_string();
                }
            }
        }
    }

    let mut dns = String::new();
    let mut connected = !ip.is_empty();
    if let Ok(out) = Command::new(&exe)
        .args(["status", "--json"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                let state = val.get("BackendState").and_then(|v| v.as_str()).unwrap_or("");
                connected = state.eq_ignore_ascii_case("Running") && !ip.is_empty();
                if let Some(name) = val
                    .get("Self")
                    .and_then(|s| s.get("DNSName"))
                    .and_then(|v| v.as_str())
                {
                    dns = name.trim_end_matches('.').to_string();
                }
            }
        }
    }

    (true, connected, ip, dns)
}
