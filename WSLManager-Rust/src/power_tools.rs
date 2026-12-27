use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::process::Command;

use crate::models::{ListeningPortInfo, StackItem, SystemdServiceInfo};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const STACK_CATALOG: &[StackItem] = &[
    StackItem {
        id: "base-utils",
        name: "기본 유틸리티 세트",
        category: "필수",
        description: "git, curl, wget, vim, htop, unzip, net-tools, build-essential",
        check_cmd: "command -v git >/dev/null && command -v curl >/dev/null && command -v htop >/dev/null && git --version | awk '{print $3}'",
        install_script: r#"
echo ">>> [기본 유틸리티] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y curl wget git vim htop unzip zip ca-certificates gnupg lsb-release net-tools iproute2 build-essential
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y curl wget git vim htop unzip net-tools iproute gcc gcc-c++ make
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm curl wget git vim htop unzip net-tools iproute2 base-devel
fi"#,
    },
    StackItem {
        id: "docker",
        name: "Docker Engine + Compose",
        category: "컨테이너",
        description: "공식 Docker Engine, docker compose 플러그인, 사용자 docker 그룹 추가",
        check_cmd: "command -v docker >/dev/null && docker --version | awk '{print $3}' | tr -d ','",
        install_script: r#"
echo ">>> [Docker Engine + Compose] 설치 중..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sh
fi
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  usermod -aG docker "$TARGET_USER" || true
fi
if pidof systemd >/dev/null 2>&1; then
  systemctl enable --now docker || true
else
  service docker start || true
fi"#,
    },
    StackItem {
        id: "nodejs",
        name: "Node.js 22 LTS + pnpm + pm2",
        category: "런타임",
        description: "NodeSource Node.js 22 LTS, npm, pnpm, pm2 프로세스 매니저",
        check_cmd: "command -v node >/dev/null && node -v",
        install_script: r#"
echo ">>> [Node.js 22 LTS + pnpm + pm2] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs
elif command -v dnf >/dev/null 2>&1; then
  curl -fsSL https://rpm.nodesource.com/setup_22.x | bash -
  dnf install -y nodejs
fi
npm install -g pnpm pm2"#,
    },
    StackItem {
        id: "python",
        name: "Python 3 + pip + venv + uv",
        category: "런타임",
        description: "python3, pip, venv 및 초고속 패키지 매니저 uv",
        check_cmd: "command -v python3 >/dev/null && python3 --version | awk '{print $2}'",
        install_script: r#"
echo ">>> [Python 3 + pip + venv + uv] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-pip python3-venv
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y python3 python3-pip
fi
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  su - "$TARGET_USER" -c "curl -LsSf https://astral.sh/uv/install.sh | sh" || true
else
  curl -LsSf https://astral.sh/uv/install.sh | sh || true
fi"#,
    },
    StackItem {
        id: "openssh",
        name: "OpenSSH + SFTP 서버",
        category: "원격",
        description: "openssh-server 설치, 호스트키 생성, SFTP 서브시스템 활성화",
        check_cmd: "[ -x /usr/sbin/sshd ] && ssh -V 2>&1 | awk '{print $1}'",
        install_script: r#"
echo ">>> [OpenSSH + SFTP 서버] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y openssh-server
fi
mkdir -p /run/sshd
ssh-keygen -A || true
if pidof systemd >/dev/null 2>&1; then
  systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd 2>/dev/null || true
else
  service ssh start 2>/dev/null || service sshd start 2>/dev/null || true
fi"#,
    },
    StackItem {
        id: "nginx",
        name: "Nginx 웹서버 / 리버스 프록시",
        category: "서버",
        description: "Nginx 설치 및 서비스 등록",
        check_cmd: "command -v nginx >/dev/null && nginx -v 2>&1 | awk -F/ '{print $2}'",
        install_script: r#"
echo ">>> [Nginx] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y nginx
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y nginx
fi
if pidof systemd >/dev/null 2>&1; then
  systemctl enable --now nginx || true
else
  service nginx start || true
fi"#,
    },
    StackItem {
        id: "postgres-redis",
        name: "PostgreSQL + Redis",
        category: "DB",
        description: "PostgreSQL 관계형 DB + Redis 인메모리 캐시 서버",
        check_cmd: "command -v psql >/dev/null && command -v redis-server >/dev/null && psql --version | awk '{print $3}'",
        install_script: r#"
echo ">>> [PostgreSQL + Redis] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql postgresql-contrib redis-server
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y postgresql-server redis
fi
if pidof systemd >/dev/null 2>&1; then
  systemctl enable --now postgresql redis-server 2>/dev/null || true
else
  service postgresql start 2>/dev/null || true
  service redis-server start 2>/dev/null || true
fi"#,
    },
    StackItem {
        id: "modern-cli",
        name: "모던 CLI (gh, rg, jq, tmux)",
        category: "개발도구",
        description: "GitHub CLI, ripgrep, fd-find, jq, tmux, tree",
        check_cmd: "command -v jq >/dev/null && command -v tmux >/dev/null && command -v rg >/dev/null && echo OK",
        install_script: r#"
echo ">>> [모던 CLI 도구] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y ripgrep fd-find jq tmux tree gh || DEBIAN_FRONTEND=noninteractive apt-get install -y ripgrep fd-find jq tmux tree
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y ripgrep fd-find jq tmux tree gh
fi"#,
    },
    StackItem {
        id: "zsh",
        name: "Zsh + Oh My Zsh",
        category: "셸",
        description: "Zsh 설치 및 Oh My Zsh 무인 구성",
        check_cmd: "command -v zsh >/dev/null && zsh --version | awk '{print $2}'",
        install_script: r#"
echo ">>> [Zsh + Oh My Zsh] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y zsh
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y zsh
fi
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  su - "$TARGET_USER" -c 'RUNZSH=no CHSH=no sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)"' || true
fi"#,
    },
    StackItem {
        id: "rust",
        name: "Rust (rustup + Cargo)",
        category: "런타임",
        description: "공식 rustup 안정판 툴체인 무인 설치",
        check_cmd: "bash -lc 'command -v rustc >/dev/null && rustc --version | awk \"{print \\$2}\"'",
        install_script: r#"
echo ">>> [Rust + Cargo] 설치 중..."
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  su - "$TARGET_USER" -c "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y"
else
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
fi"#,
    },
    StackItem {
        id: "golang",
        name: "Go (Golang)",
        category: "런타임",
        description: "Go 컴파일러 및 표준 개발 도구 설치",
        check_cmd: "bash -lc 'command -v go >/dev/null && go version | awk \"{print \\$3}\"'",
        install_script: r#"
echo ">>> [Go] 설치 중..."
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y golang-go
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y golang
fi"#,
    },
    StackItem {
        id: "tailscale-wsl",
        name: "Tailscale (WSL 리눅스 내부)",
        category: "원격",
        description: "WSL 리눅스용 Tailscale VPN 클라이언트 설치",
        check_cmd: "command -v tailscale >/dev/null && tailscale version | head -n 1",
        install_script: r#"
echo ">>> [Tailscale (Linux)] 설치 중..."
curl -fsSL https://tailscale.com/install.sh | sh
if pidof systemd >/dev/null 2>&1; then
  systemctl enable --now tailscaled || true
fi"#,
    },
];

pub fn list_listening_ports(distro: &str) -> Result<Vec<ListeningPortInfo>, String> {
    if distro.trim().is_empty() {
        return Err("대상 WSL 배포판을 선택하세요.".to_string());
    }
    let (ok, stdout, stderr) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "ss", "-tlnpH"]);
    let raw = if ok {
        stdout
    } else {
        // Older iproute2 without -H
        let (ok2, stdout2, stderr2) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "ss", "-tlnp"]);
        if !ok2 {
            let err = if stderr2.trim().is_empty() { stderr.trim() } else { stderr2.trim() };
            return Err(format!("열린 포트 조회 실패 (ss): {}", err));
        }
        stdout2.lines().skip(1).collect::<Vec<_>>().join("\n")
    };

    let mut list = Vec::new();
    let mut seen: HashSet<(u16, u32, String)> = HashSet::new();

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("State") {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // `ss -tlnpH` columns: State Recv-Q Send-Q Local_Address:Port Peer_Address:Port [Process]
        let local = cols[3];
        let Some((addr_raw, port_str)) = local.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }

        let bind_addr = addr_raw.trim_matches(|c| c == '[' || c == ']').to_string();
        let detail = if cols.len() >= 6 {
            cols[5..].join(" ")
        } else {
            String::new()
        };

        let (proc_name, pid) = parse_ss_process(&detail);
        let key = (port, pid, bind_addr.clone());
        if !seen.insert(key) {
            continue;
        }

        list.push(ListeningPortInfo {
            protocol: "TCP".to_string(),
            port,
            bind_addr,
            process_name: proc_name,
            pid,
            detail,
        });
    }

    list.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.pid.cmp(&b.pid)));
    Ok(list)
}

fn parse_ss_process(detail: &str) -> (String, u32) {
    // Example: users:(("node",pid=1234,fd=21))
    let mut name = "-".to_string();
    let mut pid = 0u32;

    if let Some(q1) = detail.find('"') {
        if let Some(q2) = detail[q1 + 1..].find('"') {
            let candidate = &detail[q1 + 1..q1 + 1 + q2];
            if !candidate.is_empty() {
                name = candidate.to_string();
            }
        }
    }
    if let Some(p_idx) = detail.find("pid=") {
        let rest = &detail[p_idx + 4..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(parsed) = digits.parse::<u32>() {
            pid = parsed;
        }
    }
    (name, pid)
}

pub fn kill_wsl_process(distro: &str, pid: u32, force: bool) -> (bool, String) {
    if distro.trim().is_empty() || pid == 0 {
        return (false, "종료할 유효한 PID를 선택하세요.".to_string());
    }
    let sig = if force { "-9" } else { "-15" };
    let pid_str = pid.to_string();
    let (ok, stdout, stderr) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "kill", sig, &pid_str]);
    if ok {
        let mode = if force { "강제 종료(SIGKILL)" } else { "정상 종료(SIGTERM)" };
        (true, format!("PID {} 프로세스에 {} 신호를 보냈습니다.", pid, mode))
    } else {
        let err = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        (false, format!("PID {} 종료 실패: {}", pid, err))
    }
}

pub fn list_systemd_services(distro: &str) -> Result<Vec<SystemdServiceInfo>, String> {
    if distro.trim().is_empty() {
        return Err("대상 WSL 배포판을 선택하세요.".to_string());
    }
    let (ok_pid, pid_out, _) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "sh", "-c", "pidof systemd || true"]);
    if !ok_pid || pid_out.trim().is_empty() {
        return Err(
            "이 배포판에서 systemd가 실행 중이 아닙니다. [WSL 고급 도구]에서 systemd=true 활성화 후 WSL을 재시작하세요."
                .to_string(),
        );
    }

    let (ok, stdout, stderr) = run_wsl_utf8(&[
        "-d",
        distro,
        "-u",
        "root",
        "--",
        "systemctl",
        "list-units",
        "--type=service",
        "--all",
        "--no-pager",
        "--no-legend",
        "--plain",
    ]);
    if !ok {
        let err = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        return Err(format!("systemd 서비스 목록 조회 실패: {}", err));
    }

    let mut services = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let mut parts = t.splitn(5, char::is_whitespace);
        let unit = parts.next().unwrap_or("").trim().to_string();
        if !unit.ends_with(".service") {
            continue;
        }
        let rest_tokens: Vec<&str> = t.split_whitespace().collect();
        if rest_tokens.len() < 4 {
            continue;
        }
        let load_state = rest_tokens[1].to_string();
        let active_state = rest_tokens[2].to_string();
        let sub_state = rest_tokens[3].to_string();
        let description = if rest_tokens.len() > 4 {
            rest_tokens[4..].join(" ")
        } else {
            String::new()
        };

        services.push(SystemdServiceInfo {
            unit,
            load_state,
            active_state,
            sub_state,
            description,
        });
    }

    // Prioritize important server daemons & running units
    services.sort_by(|a, b| {
        let pa = service_priority(&a.unit, &a.active_state);
        let pb = service_priority(&b.unit, &b.active_state);
        pb.cmp(&pa).then_with(|| a.unit.cmp(&b.unit))
    });
    Ok(services)
}

pub fn is_important_service(unit: &str) -> bool {
    let low = unit.to_ascii_lowercase();
    const POPULAR: &[&str] = &[
        "ssh.service",
        "sshd.service",
        "docker.service",
        "containerd.service",
        "nginx.service",
        "apache2.service",
        "caddy.service",
        "postgresql",
        "mysql",
        "mariadb",
        "redis",
        "mongod",
        "cron.service",
        "tailscaled.service",
        "ufw.service",
    ];
    POPULAR.iter().any(|p| low.starts_with(p))
}

fn service_priority(unit: &str, active: &str) -> u8 {
    let mut score = 0u8;
    if is_important_service(unit) {
        score += 4;
    }
    if active == "active" {
        score += 2;
    } else if active == "failed" {
        score += 1;
    }
    score
}

pub fn systemd_service_action(distro: &str, unit: &str, action: &str) -> (bool, String) {
    if distro.trim().is_empty() || unit.trim().is_empty() {
        return (false, "배포판과 대상 서비스를 선택하세요.".to_string());
    }
    if !matches!(action, "start" | "stop" | "restart" | "enable" | "disable") {
        return (false, "지원하지 않는 서비스 명령입니다.".to_string());
    }
    let (ok, stdout, stderr) = run_wsl_utf8(&["-d", distro, "-u", "root", "--", "systemctl", action, unit]);
    if ok {
        let verb = match action {
            "start" => "시작",
            "stop" => "중지",
            "restart" => "재시작",
            "enable" => "부팅 자동시작 활성화",
            _ => "부팅 자동시작 해제",
        };
        (true, format!("서비스 '{}' {} 완료", unit, verb))
    } else {
        let err = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
        (false, format!("서비스 '{}' {} 실패: {}", unit, action, err))
    }
}

pub fn open_systemd_logs(distro: &str, unit: &str) -> bool {
    if Command::new("wt.exe")
        .args(["-w", "0", "new-tab", "wsl.exe", "-d", distro, "-u", "root", "--", "journalctl", "-u", unit, "-n", "100", "-f"])
        .spawn()
        .is_ok()
    {
        return true;
    }
    Command::new("wsl.exe")
        .args(["-d", distro, "-u", "root", "--", "journalctl", "-u", unit, "-n", "100", "-f"])
        .spawn()
        .is_ok()
}

pub fn check_installed_stacks(distro: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    if distro.trim().is_empty() {
        return result;
    }
    let mut script = String::new();
    for item in STACK_CATALOG {
        script.push_str(&format!(
            "v=$({cmd} 2>/dev/null | head -n 1); if [ -n \"$v\" ]; then echo \"{id}=INSTALLED:$v\"; else echo \"{id}=MISSING\"; fi\n",
            cmd = item.check_cmd,
            id = item.id
        ));
    }
    let (ok, stdout, _) = run_wsl_utf8(&["-d", distro, "--", "sh", "-c", &script]);
    if !ok {
        return result;
    }
    for line in stdout.lines() {
        if let Some((id, rest)) = line.split_once('=') {
            if let Some(ver) = rest.strip_prefix("INSTALLED:") {
                result.insert(id.trim().to_string(), format!("설치됨 ({})", ver.trim()));
            } else {
                result.insert(id.trim().to_string(), "미설치".to_string());
            }
        }
    }
    result
}

pub fn launch_stack_provisioning(distro: &str, selected_ids: &[String]) -> (bool, String) {
    if distro.trim().is_empty() {
        return (false, "대상 WSL 배포판을 선택하세요.".to_string());
    }
    if selected_ids.is_empty() {
        return (false, "설치할 스택 항목을 하나 이상 체크하세요.".to_string());
    }

    let (_, who_out, _) = run_wsl_utf8(&["-d", distro, "--", "whoami"]);
    let target_user = who_out.trim().to_string();

    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\nset -e\n");
    script.push_str(&format!("TARGET_USER=\"{}\"\n", target_user));
    script.push_str("echo '========================================='\n");
    script.push_str(&format!("echo ' WSL Manager 원클릭 스택 프로비저닝 ({})'\n", distro));
    script.push_str("echo '========================================='\n\n");

    let mut count = 0usize;
    for item in STACK_CATALOG {
        if selected_ids.iter().any(|x| x == item.id) {
            script.push_str(item.install_script);
            script.push_str("\necho ''\n");
            count += 1;
        }
    }

    if count == 0 {
        return (false, "선택된 유효한 스택 항목이 없습니다.".to_string());
    }

    script.push_str("echo '========================================='\n");
    script.push_str("echo ' 모든 선택한 스택 설치가 완료되었습니다!'\n");
    script.push_str("echo '========================================='\n");
    script.push_str("read -p '엔터를 누르면 창이 닫힙니다...' _\n");

    let tmp_dir = std::env::temp_dir().join("WSLManager");
    let _ = fs::create_dir_all(&tmp_dir);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let win_script = tmp_dir.join(format!("provision_{:x}.sh", stamp));
    if let Err(e) = fs::write(&win_script, script.as_bytes()) {
        return (false, format!("프로비저닝 스크립트 생성 실패: {}", e));
    }

    let wsl_script = windows_path_to_wsl(&win_script.to_string_lossy());
    let run_cmd = format!("bash \"{}\"", wsl_script);

    let launched = if Command::new("wt.exe")
        .args(["-w", "0", "new-tab", "wsl.exe", "-d", distro, "-u", "root", "--", "bash", "-c", &run_cmd])
        .spawn()
        .is_ok()
    {
        true
    } else {
        Command::new("wsl.exe")
            .args(["-d", distro, "-u", "root", "--", "bash", "-c", &run_cmd])
            .spawn()
            .is_ok()
    };

    if launched {
        (true, format!("'{}'에서 {}개 스택 원클릭 설치 터미널을 시작했습니다.", distro, count))
    } else {
        (false, "설치 터미널 실행에 실패했습니다.".to_string())
    }
}

fn windows_path_to_wsl(win_path: &str) -> String {
    let bytes = win_path.as_bytes();
    if bytes.len() >= 3 && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = win_path[2..].replace('\\', "/");
        return format!("/mnt/{}{}", drive, rest);
    }
    win_path.replace('\\', "/")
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
