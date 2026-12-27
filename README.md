# WSL Manager (Ultra-Lightweight Native Rust)

Windows 10/11 환경에서 **WSL2 배포판, Docker, SSH/SFTP 원격 접속, 포트·systemd 서비스, 멀티 PC 클러스터, 내장 웹 대시보드**까지 한 번에 관리하는 초경량 네이티브 Rust 데스크톱 도구입니다.

WebView2, Electron, .NET 런타임 없이 **순수 Win32 API + Rust**로만 제작되어 실행 파일 **1 MB 미만**, 트레이 상주 메모리 **~3.4 MB**로 동작합니다.

---

## 주요 특징

| 항목 | 실측 스펙 |
| :--- | :--- |
| **단일 실행파일 크기** | **~1.04 MB** (외부 DLL 불필요, Windows 기본 DLL만 사용) |
| **설치 파일 크기** | **~2.3 MB** (Inno Setup) |
| **트레이 상주 메모리 (`--minimized`)** | **WorkingSet ~4.3 MB** / **Private ~3.7 MB** |
| **창 활성 시 메모리** | **Private ~4.3 MB** (WebView2/자식 프로세스 0개) |
| **권한 모델** | 일반 사용자 모드 실행 + 방화벽/`netsh`/디스크 압축 시에만 자동 UAC 분리 |

---

## 핵심 기능

### 1. 실시간 WSL2 대시보드 & 배포판 관리
- `NtQuerySystemInformation` 기반 `vmmemWSL` **CPU / RAM 실시간 모니터링** (관리자 권한 없이 동작) 및 60초 그래프
- 설치된 배포판별 **VHDX 할당 용량 + Linux 실제 사용량(`df -B1 /`)** 및 호스트 드라이브 여유 공간 표시
- 배포판 **온라인 추가(`--list --online` / `--install`) · 삭제(`--unregister`) · 백그라운드 시작 · 종료 · 전체 종료 · 페이지 캐시 정리(`drop_caches`) · 기본 지정 · VHDX 디스크 압축(`diskpart compact`)**
- 원클릭 **Windows Terminal / 파일 탐색기(`\\wsl.localhost`) / VS Code Remote / 내부 IP 복사**

### 2. 원격 접속 (SSH · SFTP · Tailscale)
- **다른 PC → 이 PC(WSL) 원클릭 개방:** 배포판 내 `openssh-server` 자동 설치, `internal-sftp` 구성, `sshd` 시작, Windows 방화벽 개방, NAT 모드 `netsh portproxy` 포워딩까지 한 번에 설정
- **공개키 등록:** `.pub` 파일 또는 클립보드에서 `~/.ssh/authorized_keys` 원클릭 등록
- **Windows 자체 OpenSSH 서버(포트 22)** 원클릭 설치/시작/중지
- **Tailscale 자동 감지 & 원클릭 연동:** `100.x.x.x` IP 및 MagicDNS 감지, 외부망용 SSH/SFTP 명령어 자동 생성
- **원격 서버 접속 클라이언트:** 서버 프로필 저장 + `~/.ssh/config` 가져오기 + SSH/SFTP/SCP 실행

### 3. 멀티 PC 통합 관리 & 내장 웹 대시보드
- **내장 초경량 에이전트 (기본 포트 `19480`, 추가 메모리 0 MB):**
  - 128비트 랜덤 **Bearer 보안 토큰** 인증 (상수 시간 비교)
  - **`wslm://IP:포트#토큰` 연결 코드** 원클릭 복사·붙여넣기 페어링 및 **LAN UDP 자동 검색**
  - 메인 PC에서 여러 대의 Windows PC를 한 표로 모니터링하고 **원격 WSL/Docker 제어, 일괄 캐시 정리, 전체 PC 동시 명령 실행** 지원
- **내장 웹 대시보드 (`http://<LAN 또는 Tailscale IP>:19480/`) & QR 코드:**
  - 스마트폰·태블릿·Mac·다른 PC 브라우저에서 **QR 코드 스캔** 또는 원클릭 링크로 접속해 **웹 파일 탐색기 · 원격 화면 · WSL · Docker · 열린 포트 Kill · systemd · USB(usbipd) · 원격 명령 · 멀티 PC 클러스터**까지 통합 제어
- **웹 파일 탐색기 & 스트리밍 업로드/다운로드:**
  - Windows 드라이브(`C:\`, `D:\`, 다운로드/바탕화면/홈)와 WSL 리눅스 파일시스템(`\\wsl.localhost\<배포판>`)을 브라우저에서 바로 탐색
  - **드래그 & 드롭 다중 파일 스트리밍 업로드(최대 512 MB, 64 KB 청크로 RAM 증가 없음)**, 스트리밍 다운로드, 새 폴더 생성, 안전 삭제 지원
- **하이브리드 원격 화면 제어 (멀티 모니터 + 클립보드 동기화 + TailRemote 연동):**
  - **내장 원격 화면 (`원격 화면` 탭):** 별도 앱 설치 없이 순수 Rust Win32(`BitBlt` + `SendInput`)로 이 PC 및 클러스터의 모든 Windows PC 화면을 실시간 스트리밍(5~15 FPS, 화질/해상도 조절)
  - **멀티 모니터 선택 (`모니터 1 / 모니터 2 / 전체 화면`)** 및 가상 데스크톱 정밀 마우스 좌표 매핑, **PC ↔ 브라우저 양방향 클립보드 동기화**, 터치 우클릭·한글 텍스트·단축키(`Win`, `Alt+Tab`, `작업관리자` 등) 지원 (화면 미시청 시 추가 RAM 0 MB)
  - **TailRemote 원클릭 연동:** 60~120 FPS 하드웨어 가속이 필요할 때 버튼 하나로 TailRemote 실행 또는 바로 열기 지원
- **무인 서버 운영 & 전원/WoL · 알림 · 예약 자동 백업 · USB 패스스루:**
  - **절전 모드 방지(Keep-Awake)**, **Wake-on-LAN(WoL 매직 패킷 + 클러스터 MAC 자동 학습)**, 원격 PC 화면 잠금/재부팅/종료, 부팅 시 WSL `sshd` 자동 복구
  - **웹 실시간 로그 뷰어:** Docker(`docker logs`) 및 systemd(`journalctl`) 로그를 브라우저 내 2초 자동 갱신 터미널로 실시간 확인
  - **선제 경고 & 웹훅 알림:** C: 드라이브 여유 공간 부족 경고(트레이 + **Discord / Telegram 웹훅**)
  - **예약 자동 백업 & USB 패스스루:** 주기적 WSL `.tar` 자동 백업 + 최신 `N`개 자동 로테이션, `usbipd-win` USB 장치 조회 및 원클릭 WSL 연결/해제

### 4. 포트 · systemd 서비스 · Docker · 스택 프로비저닝 · 고급 도구
- **열린 포트 & 프로세스 Kill:** `ss -tlnp` 파싱으로 포트 점유 프로세스 확인 및 `SIGTERM` / `SIGKILL(-9)` 종료
- **`systemd` 서비스 관리자:** `ssh`, `docker`, `nginx`, `postgresql` 등 시작/중지/재시작/자동시작/`journalctl -f` 로그
- **Docker / Podman 관리:** 실행 중/전체 필터, Compose 스택 일괄 제어, 1회성 `stats` 측정, `system prune`, 포트 브라우저 열기
- **새 PC 원클릭 스택 프로비저닝:** Docker, Node.js 22 LTS, Python+uv, OpenSSH, Nginx, PostgreSQL+Redis, Rust, Go 등 12종 스택 설치 상태 점검 및 원클릭 일괄 설치
- **WSL 고급 도구:** VHDX 다른 드라이브 이동, 배포판 복제, `/etc/wsl.conf` 편집(`systemd=true` 1클릭), 비밀번호 재설정, 빠른 명령 실행기
- **네트워크 / `.wslconfig` / 백업·복원 / 자동화:** Mirrored 모드 전환, NAT 1:1 자동 포트 동기화, 주석 보존 `.wslconfig` 양방향 편집, `.tar` 백업/복원, 부팅 시 트레이 자동 실행 및 동적 시스템 트레이(실행 초록 / 중지 회색)

---

## 다운로드 및 설치

[Releases](../../releases) 페이지에서 원하는 방식을 다운로드하세요.

1. **설치 파일 (권장):** `WSLManager-Lite-Setup-x.x.x.exe` 실행
2. **무설치 포터블:** `WSLManager-Lite-x.x.x.exe` 단일 파일 바로 실행

> **Windows SmartScreen 안내:** 코드 서명 인증서가 없는 개인 오픈소스 빌드이므로 최초 실행 시 "Windows의 PC 보호" 창이 표시될 수 있습니다. **추가 정보 → 실행**을 클릭하거나, 아래 방법으로 소스에서 직접 빌드해 사용할 수 있습니다.

---

## 소스에서 직접 빌드

### 요구 사항
- Windows 10/11 (x64)
- Rust toolchain (`stable-x86_64-pc-windows-msvc` 또는 `stable-x86_64-pc-windows-gnu` + MinGW)
- (선택) Inno Setup 6 (`ISCC.exe`) — 설치 파일 생성 시

### 빌드 명령 (PowerShell)

```powershell
# 자동 빌드 + 경로 익명화 + 포터블/설치 파일 패키징
.\build-rust-release.ps1
```

또는 직접 Cargo 빌드:

```powershell
cd WSLManager-Rust
cargo build --release
```

---

## 설정 파일 위치

모든 개인 설정, SSH 프로필, 클러스터 노드 목록, 보안 토큰은 리포지토리가 아닌 로컬 사용자 폴더에만 저장됩니다:

- `%APPDATA%\WSLManager\config.json`
- `%APPDATA%\WSLManager\ssh_profiles.json`
- `%APPDATA%\WSLManager\cluster_nodes.json`

## 라이선스

[MIT License](LICENSE)
