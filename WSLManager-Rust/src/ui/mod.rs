pub mod add_distro_dialog;
pub mod chart;

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, POINT, RECT, SIZE, WPARAM, LRESULT};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect, FrameRect, GetTextExtentPoint32W,
    InvalidateRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, DT_LEFT, DT_SINGLELINE,
    DT_VCENTER, HBRUSH, HDC, HFONT, PAINTSTRUCT, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, INITCOMMONCONTROLSEX, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES,
    LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW, LVIF_TEXT, LVITEMW,
    LVM_DELETEALLITEMS, LVM_GETITEMCOUNT, LVM_GETITEMSTATE, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW,
    LVM_INSERTITEMW, LVM_SETBKCOLOR, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMSTATE,
    LVM_SETITEMTEXTW, LVM_SETTEXTBKCOLOR, LVM_SETTEXTCOLOR, LVNI_SELECTED, LVS_EX_CHECKBOXES,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT, LVS_SHOWSELALWAYS,
    LVS_SINGLESEL, NMHDR, NM_DBLCLK,
};
use windows_sys::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
    DestroyWindow, DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW,
    GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, LoadCursorW, MessageBoxW,
    MoveWindow, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
    SendMessageW, SetForegroundWindow, SetWindowLongPtrW, SetWindowTextW, ShowWindow,
    TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON,
    CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CBN_SELCHANGE,
    EN_CHANGE, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_WANTRETURN, GWLP_USERDATA,
    HICON, ICON_BIG, ICON_SMALL, IDC_ARROW, IDYES, LB_INSERTSTRING, LB_RESETCONTENT,
    MB_DEFBUTTON2, MB_ICONWARNING, MB_YESNO, MF_DISABLED, MF_GRAYED, MF_POPUP, MF_SEPARATOR,
    MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_LBUTTONDBLCLK, WM_NOTIFY, WM_NULL, WM_PAINT, WM_POWERBROADCAST, WM_RBUTTONUP, WM_SETFONT,
    WM_SETICON, WM_SIZE, WM_SYSCOMMAND, SC_MINIMIZE, WNDCLASSW, WS_BORDER, WS_CHILD, WS_HSCROLL,
    WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VSCROLL,
};

use crate::automation::AutomationService;
use crate::cluster::{
    build_pairing_code, discover_lan_peers, fetch_node_docker, fetch_node_status, local_hostname,
    parse_pairing_code, send_node_docker_action, send_node_exec, send_node_power_action,
    send_node_wsl_action, ClusterAgent, DiscoveredPeer, NodeStatusSnapshot, RemoteDockerInfo,
};
use crate::elevation::is_administrator;
use crate::models::{
    default_id, format_bytes, ActivePortProxy, ClusterNode, DockerContainer, ListeningPortInfo,
    PortMappingRule, ResourceSample, SshProfile, SystemdServiceInfo, WslConfigModel, WslDistro,
};
use crate::monitor::ResourceMonitor;
use crate::port_forward::PortForwardService;
use crate::power_tools::{
    check_installed_stacks, is_important_service, kill_wsl_process, launch_stack_provisioning,
    list_listening_ports, list_systemd_services, open_systemd_logs, systemd_service_action,
    STACK_CATALOG,
};
use crate::remote_access::{
    import_ssh_config_profiles, open_sftp_client, open_ssh_client, run_scp_download,
    run_scp_upload, RemoteAccessService, RemoteAccessStatus,
};
use crate::remote_screen::{launch_or_open_tailremote, show_qr_dialog};
use crate::server_ops::{
    list_usb_devices, send_webhook_alert, send_wol_magic_packet, set_keep_awake,
    start_maintenance_watcher,
};
use crate::settings::SettingsService;
use crate::ui::add_distro_dialog::show_add_distro_dialog;
use crate::ui::chart::{paint_line_chart, rgb, ChartColors};
use crate::win32_util::{
    apply_dark_titlebar, apply_square_corners, browse_folder_dialog, copy_text_to_clipboard,
    from_wide_slice, get_clipboard_text, get_drive_free_and_total, is_windows_dark_mode,
    load_hicon_from_ico_bytes, logical_cpu_count, now_hms, open_any_file_dialog, open_tar_dialog,
    open_url_in_browser, save_tar_dialog, to_wide,
};
use crate::wsl_cli::WslCliService;
use crate::wsl_config::WslConfigService;

const APP_ICO_BYTES: &[u8] = include_bytes!("../../assets/app.ico");
const TRAY_RUNNING_ICO_BYTES: &[u8] = include_bytes!("../../assets/tray_running.ico");
const TRAY_STOPPED_ICO_BYTES: &[u8] = include_bytes!("../../assets/tray_stopped.ico");

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_UI_EVENT: u32 = WM_APP + 2;
const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;

const SIDEBAR_W: i32 = 188;
const STATUSBAR_H: i32 = 28;

// Navigation button IDs
const ID_NAV_DASHBOARD: usize = 100;
const ID_NAV_PORT: usize = 101;
const ID_NAV_CONFIG: usize = 102;
const ID_NAV_BACKUP: usize = 103;
const ID_NAV_SETTINGS: usize = 104;
const ID_NAV_DOCKER: usize = 105;
const ID_NAV_REMOTE: usize = 106;
const ID_NAV_TOOLS: usize = 107;
const ID_NAV_PORTSVC: usize = 108;
const ID_NAV_PROVISION: usize = 109;
const ID_NAV_CLUSTER: usize = 110;

// Dashboard control IDs
const ID_DASH_REFRESH: usize = 200;
const ID_DASH_DROPCACHE_ALL: usize = 201;
const ID_DASH_SHUTDOWN_ALL: usize = 202;
const ID_DASH_ADD_DISTRO: usize = 203;
const ID_DASH_TERM: usize = 204;
const ID_DASH_START: usize = 205;
const ID_DASH_DROPCACHE: usize = 206;
const ID_DASH_TERMINATE: usize = 207;
const ID_DASH_DELETE: usize = 208;
const ID_DASH_LIST: usize = 209;
const ID_DASH_EXPLORER: usize = 210;
const ID_DASH_VSCODE: usize = 211;
const ID_DASH_COPY_IP: usize = 212;
const ID_DASH_SET_DEFAULT: usize = 213;
const ID_DASH_COMPACT_VHDX: usize = 214;

// Port Forward control IDs
const ID_PF_MIRRORED: usize = 300;
const ID_PF_RESTART_WSL: usize = 301;
const ID_PF_AUTOSYNC_CHK: usize = 302;
const ID_PF_AUTOSYNC_DISTRO: usize = 303;
const ID_PF_AUTOSYNC_NOW: usize = 304;
const ID_PF_AUTOSYNC_CLEAR: usize = 305;
const ID_PF_PROTO: usize = 306;
const ID_PF_LADDR: usize = 307;
const ID_PF_LPORT: usize = 308;
const ID_PF_CPORT: usize = 309;
const ID_PF_DISTRO: usize = 310;
const ID_PF_AUTOIP: usize = 311;
const ID_PF_FIREWALL: usize = 312;
const ID_PF_ADD_RULE: usize = 313;
const ID_PF_DEL_RULE: usize = 314;
const ID_PF_APPLY_RULES: usize = 315;
const ID_PF_REFRESH_PROXIES: usize = 316;
const ID_PF_RULES_LIST: usize = 317;
const ID_PF_ACTIVE_LIST: usize = 318;

// .wslconfig control IDs
const ID_CFG_MEMORY: usize = 400;
const ID_CFG_PROCS: usize = 401;
const ID_CFG_SWAP: usize = 402;
const ID_CFG_RECLAIM: usize = 403;
const ID_CFG_NETMODE: usize = 404;
const ID_CFG_RAW: usize = 405;
const ID_CFG_RELOAD: usize = 406;
const ID_CFG_SAVE: usize = 407;
const ID_CFG_SAVE_RESTART: usize = 408;

// Backup control IDs
const ID_BK_EXP_DISTRO: usize = 500;
const ID_BK_EXP_PATH: usize = 501;
const ID_BK_EXP_BROWSE: usize = 502;
const ID_BK_EXP_RUN: usize = 503;
const ID_BK_IMP_NAME: usize = 504;
const ID_BK_IMP_LOC: usize = 505;
const ID_BK_IMP_LOC_BROWSE: usize = 506;
const ID_BK_IMP_TAR: usize = 507;
const ID_BK_IMP_TAR_BROWSE: usize = 508;
const ID_BK_IMP_RUN: usize = 509;
const ID_BK_LOG: usize = 510;

// Settings control IDs
const ID_SET_STARTUP: usize = 600;
const ID_SET_DISTRO_LIST: usize = 601;
const ID_SET_RUN_AUTOSTART: usize = 602;
const ID_SET_AUTOCACHE: usize = 603;
const ID_SET_THRESHOLD: usize = 604;
const ID_SET_INTERVAL: usize = 605;
const ID_SET_SAVE: usize = 606;
const ID_SET_LOG: usize = 607;
const ID_SET_THEME: usize = 608;
const ID_SET_BOOT_MINIMIZED: usize = 609;
const ID_SET_CLOSE_TO_TRAY: usize = 610;
const ID_SET_MIN_TO_TRAY: usize = 611;
const ID_SET_TRAY_NOTIFY: usize = 612;
const ID_SET_HIDE_NOW: usize = 613;
const ID_SET_KEEP_AWAKE: usize = 614;
const ID_SET_LOW_DISK: usize = 615;
const ID_SET_WEBHOOK_URL: usize = 616;
const ID_SET_WEBHOOK_TEST: usize = 617;
const ID_SET_AUTOBACKUP: usize = 618;
const ID_SET_AB_HOURS: usize = 619;
const ID_SET_AB_KEEP: usize = 620;
const ID_SET_AB_DIR: usize = 621;
const ID_SET_AB_BROWSE: usize = 622;

// Docker control IDs
const ID_DK_DISTRO: usize = 700;
const ID_DK_ONLY_RUNNING: usize = 701;
const ID_DK_REFRESH: usize = 702;
const ID_DK_START: usize = 703;
const ID_DK_STOP: usize = 704;
const ID_DK_RESTART: usize = 705;
const ID_DK_LOGS: usize = 706;
const ID_DK_SHELL: usize = 707;
const ID_DK_BROWSER: usize = 708;
const ID_DK_REMOVE: usize = 709;
const ID_DK_LIST: usize = 710;
const ID_DK_STACK_START: usize = 711;
const ID_DK_STACK_STOP: usize = 712;
const ID_DK_STATS: usize = 713;
const ID_DK_PRUNE: usize = 714;

// Remote Access (SSH / SFTP Host & Client) control IDs
const ID_REM_DISTRO: usize = 800;
const ID_REM_PORT: usize = 801;
const ID_REM_ALLOW_PW: usize = 802;
const ID_REM_REFRESH: usize = 803;
const ID_REM_SETUP_WSL: usize = 804;
const ID_REM_STOP_WSL: usize = 805;
const ID_REM_CMD_VIEW: usize = 806;
const ID_REM_COPY_SSH: usize = 807;
const ID_REM_COPY_SFTP: usize = 808;
const ID_REM_ADD_KEY_FILE: usize = 809;
const ID_REM_ADD_KEY_CLIP: usize = 810;
const ID_REM_WIN_ENABLE: usize = 811;
const ID_REM_WIN_DISABLE: usize = 812;
const ID_REM_WIN_COPY: usize = 813;
const ID_REM_CLI_NAME: usize = 814;
const ID_REM_CLI_HOST: usize = 815;
const ID_REM_CLI_PORT: usize = 816;
const ID_REM_CLI_USER: usize = 817;
const ID_REM_CLI_KEY: usize = 818;
const ID_REM_CLI_KEY_BROWSE: usize = 819;
const ID_REM_CLI_ADD: usize = 820;
const ID_REM_CLI_IMPORT: usize = 821;
const ID_REM_CLI_SSH: usize = 822;
const ID_REM_CLI_SFTP: usize = 823;
const ID_REM_CLI_UPLOAD: usize = 824;
const ID_REM_CLI_DOWNLOAD: usize = 825;
const ID_REM_CLI_DEL: usize = 826;
const ID_REM_CLI_LIST: usize = 827;
const ID_REM_TS_SETUP: usize = 828;
const ID_REM_TS_COPY_SSH: usize = 829;
const ID_REM_TS_COPY_SFTP: usize = 830;

// Ports & Systemd Services page control IDs
const ID_PS_DISTRO: usize = 880;
const ID_PS_REFRESH: usize = 881;
const ID_PS_KILL_TERM: usize = 882;
const ID_PS_KILL_FORCE: usize = 883;
const ID_PS_OPEN_BROWSER: usize = 884;
const ID_PS_PORT_LIST: usize = 885;
const ID_PS_CHK_IMPORTANT: usize = 886;
const ID_PS_SVC_START: usize = 887;
const ID_PS_SVC_STOP: usize = 888;
const ID_PS_SVC_RESTART: usize = 889;
const ID_PS_SVC_ENABLE: usize = 890;
const ID_PS_SVC_DISABLE: usize = 891;
const ID_PS_SVC_LOGS: usize = 892;
const ID_PS_SVC_ENABLE_SYSTEMD: usize = 893;
const ID_PS_SVC_LIST: usize = 894;

// Stack Provisioning page control IDs
const ID_PV_DISTRO: usize = 910;
const ID_PV_CHECK: usize = 911;
const ID_PV_INSTALL: usize = 912;
const ID_PV_SEL_ALL: usize = 913;
const ID_PV_SEL_NONE: usize = 914;
const ID_PV_PRESET_SERVER: usize = 915;
const ID_PV_PRESET_DEV: usize = 916;
const ID_PV_LIST: usize = 917;

// Multi-PC Cluster control IDs
const ID_CL_PORT: usize = 930;
const ID_CL_AUTOSTART: usize = 931;
const ID_CL_START_AGENT: usize = 932;
const ID_CL_STOP_AGENT: usize = 933;
const ID_CL_REGEN_TOKEN: usize = 934;
const ID_CL_COPY_LAN: usize = 935;
const ID_CL_COPY_TS: usize = 936;
const ID_CL_ADD_CLIP: usize = 937;
const ID_CL_DISCOVER: usize = 938;
const ID_CL_REFRESH_ALL: usize = 939;
const ID_CL_DEL_NODE: usize = 940;
const ID_CL_BCAST_CACHE: usize = 941;
const ID_CL_BCAST_SHUTDOWN: usize = 942;
const ID_CL_NODE_LIST: usize = 943;
const ID_CL_DISTRO: usize = 944;
const ID_CL_WSL_START: usize = 945;
const ID_CL_WSL_STOP: usize = 946;
const ID_CL_WSL_CACHE: usize = 947;
const ID_CL_WSL_SHUTDOWN: usize = 948;
const ID_CL_OPEN_SSH: usize = 949;
const ID_CL_OPEN_SFTP: usize = 950;
const ID_CL_DK_REFRESH: usize = 951;
const ID_CL_DK_START: usize = 952;
const ID_CL_DK_STOP: usize = 953;
const ID_CL_DK_RESTART: usize = 954;
const ID_CL_DK_LIST: usize = 955;
const ID_CL_CMD_INPUT: usize = 956;
const ID_CL_CMD_RUN_ONE: usize = 957;
const ID_CL_CMD_RUN_ALL: usize = 958;
const ID_CL_OUTPUT: usize = 959;
const ID_CL_OPEN_WEB: usize = 960;
const ID_CL_COPY_WEB_URL: usize = 961;
const ID_CL_QR_CODE: usize = 962;
const ID_CL_TAILREMOTE: usize = 963;
const ID_CL_WOL: usize = 964;
const ID_CL_LOCK_PC: usize = 965;

// WSL Power Tools control IDs
const ID_TL_DISTRO: usize = 850;
const ID_TL_PASSWD: usize = 851;
const ID_TL_WSL_STATUS: usize = 852;
const ID_TL_WSL_UPDATE: usize = 853;
const ID_TL_WSL_VER2: usize = 854;
const ID_TL_NEW_NAME: usize = 855;
const ID_TL_TARGET_DIR: usize = 856;
const ID_TL_DIR_BROWSE: usize = 857;
const ID_TL_MOVE: usize = 858;
const ID_TL_CLONE: usize = 859;
const ID_TL_CONF_LOAD: usize = 860;
const ID_TL_CONF_SYSTEMD: usize = 861;
const ID_TL_CONF_SAVE: usize = 862;
const ID_TL_CONF_EDIT: usize = 863;
const ID_TL_CMD_INPUT: usize = 864;
const ID_TL_CMD_ROOT: usize = 865;
const ID_TL_CMD_RUN: usize = 866;
const ID_TL_PRESET_DF: usize = 867;
const ID_TL_PRESET_FREE: usize = 868;
const ID_TL_PRESET_PORTS: usize = 869;
const ID_TL_PRESET_APT: usize = 870;
const ID_TL_OUTPUT: usize = 871;
const ID_TL_PRESET_USB: usize = 872;

// Tray menu IDs
const ID_TRAY_SHOW: usize = 9001;
const ID_TRAY_SHUTDOWN_ALL: usize = 9002;
const ID_TRAY_DROPCACHE_ALL: usize = 9003;
const ID_TRAY_EXIT: usize = 9004;
const ID_TRAY_DISTRO_BASE: usize = 10000; // per distro: +0=Term, +1=Start, +2=Terminate, +3=Explorer, +4=VSCode, +5=CopyIP
const ID_TRAY_DOCKER_BASE: usize = 20000; // per running docker container

#[derive(Clone, Copy)]
struct ThemePalette {
    dark: bool,
    bg: COLORREF,
    sidebar: COLORREF,
    card: COLORREF,
    border: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    accent: COLORREF,
    grid: COLORREF,
    cpu_line: COLORREF,
    cpu_fill: COLORREF,
    ram_line: COLORREF,
    ram_fill: COLORREF,
    disk_val: COLORREF,
}

impl ThemePalette {
    fn light() -> Self {
        // Claude Code Warm Paper & Terracotta
        Self {
            dark: false,
            bg: rgb(250, 249, 245),
            sidebar: rgb(243, 241, 234),
            card: rgb(255, 255, 255),
            border: rgb(229, 225, 214),
            text: rgb(31, 30, 28),
            muted: rgb(118, 112, 102),
            accent: rgb(201, 100, 66),
            grid: rgb(236, 232, 223),
            cpu_line: rgb(201, 100, 66),
            cpu_fill: rgb(249, 235, 229),
            ram_line: rgb(61, 139, 85),
            ram_fill: rgb(228, 243, 233),
            disk_val: rgb(184, 122, 40),
        }
    }

    fn dark() -> Self {
        // Claude Code Warm Charcoal & Terracotta
        Self {
            dark: true,
            bg: rgb(25, 24, 22),
            sidebar: rgb(20, 19, 17),
            card: rgb(33, 31, 28),
            border: rgb(52, 48, 43),
            text: rgb(244, 241, 234),
            muted: rgb(156, 149, 138),
            accent: rgb(217, 119, 87),
            grid: rgb(46, 43, 38),
            cpu_line: rgb(217, 119, 87),
            cpu_fill: rgb(62, 40, 32),
            ram_line: rgb(121, 184, 128),
            ram_fill: rgb(32, 52, 36),
            disk_val: rgb(223, 176, 99),
        }
    }

    fn from_mode(mode: &str) -> Self {
        match mode.to_ascii_lowercase().as_str() {
            "dark" => Self::dark(),
            "light" => Self::light(),
            _ => if is_windows_dark_mode() { Self::dark() } else { Self::light() },
        }
    }
}

pub enum UiEvent {
    Sample(ResourceSample),
    DistrosLoaded(Vec<WslDistro>),
    Status(String),
    Notify(String, String),
    ProxiesLoaded(Vec<ActivePortProxy>),
    ManualRulesApplied(Vec<PortMappingRule>, String),
    AutoPortsUpdated(Vec<u16>, String),
    BackupLog(String),
    AutomationLog(String),
    DockerLoaded(Result<(String, Vec<DockerContainer>), String>),
    DockerStatsLoaded(Result<HashMap<String, String>, String>),
    RemoteStatusLoaded(RemoteAccessStatus),
    WslConfLoaded(String),
    ToolOutput(String, String),
    PortsLoaded(Result<Vec<ListeningPortInfo>, String>),
    ServicesLoaded(Result<Vec<SystemdServiceInfo>, String>),
    StacksChecked(HashMap<String, String>),
    ClusterStatusesLoaded(Vec<(String, Result<NodeStatusSnapshot, String>)>),
    ClusterDockerLoaded(String, Result<Vec<RemoteDockerInfo>, String>),
    ClusterPeersDiscovered(Vec<DiscoveredPeer>),
    ClusterOutput(String, String),
}

struct AppState {
    hwnd: HWND,
    activate_msg_id: u32,
    allow_close: bool,
    active_page: usize,
    is_syncing_cfg: bool,
    last_vmmem_running: Option<bool>,
    is_any_wsl_running: bool,

    // Services
    settings: SettingsService,
    wsl_config: WslConfigService,
    wsl_cli: WslCliService,
    monitor: ResourceMonitor,
    port_forward: PortForwardService,
    automation: AutomationService,
    remote_access: RemoteAccessService,
    cluster_agent: ClusterAgent,
    maintenance_stop: Arc<AtomicBool>,

    // Event queue from worker threads
    events: Arc<Mutex<VecDeque<UiEvent>>>,

    // Live Data
    distros: Vec<WslDistro>,
    tray_menu_distros: Vec<String>,
    tray_menu_docker: Vec<DockerContainer>,
    docker_containers: Vec<DockerContainer>,
    docker_visible_indices: Vec<usize>,
    docker_runtime: String,
    manual_rules: Vec<PortMappingRule>,
    active_proxies: Vec<ActivePortProxy>,
    auto_synced_ports: Vec<u16>,
    ssh_profiles: Vec<SshProfile>,
    last_remote_status: Option<RemoteAccessStatus>,
    listening_ports: Vec<ListeningPortInfo>,
    systemd_services: Vec<SystemdServiceInfo>,
    systemd_visible_indices: Vec<usize>,
    stack_statuses: HashMap<String, String>,
    cluster_nodes: Vec<ClusterNode>,
    cluster_snapshots: HashMap<String, Result<NodeStatusSnapshot, String>>,
    cluster_remote_docker: Vec<RemoteDockerInfo>,
    status_text: String,
    privilege_text: String,
    total_disk_text: String,
    host_free_text: String,

    // Theme & GDI resources
    theme: ThemePalette,
    icon_app: HICON,
    icon_running: HICON,
    icon_stopped: HICON,
    font_normal: HFONT,
    font_bold: HFONT,
    font_title: HFONT,
    font_kpi_val: HFONT,
    font_small: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    brush_sidebar: HBRUSH,
    brush_card: HBRUSH,

    // Navigation buttons
    nav_buttons: [HWND; 11],

    // Page control groups (for show/hide)
    page_controls: [Vec<HWND>; 11],

    // Specific controls
    dash_list: HWND,
    dash_btn_refresh: HWND,
    dash_btn_dropall: HWND,
    dash_btn_shutdown: HWND,
    dash_btn_add: HWND,
    dash_btn_term: HWND,
    dash_btn_start: HWND,
    dash_btn_drop: HWND,
    dash_btn_terminate: HWND,
    dash_btn_delete: HWND,
    dash_btn_explorer: HWND,
    dash_btn_vscode: HWND,
    dash_btn_copyip: HWND,
    dash_btn_setdefault: HWND,
    dash_btn_compact: HWND,

    // Port forward controls
    pf_chk_mirrored: HWND,
    pf_chk_autosync: HWND,
    pf_cmb_autosync_distro: HWND,
    pf_lbl_synced_ports: HWND,
    pf_cmb_proto: HWND,
    pf_txt_laddr: HWND,
    pf_txt_lport: HWND,
    pf_txt_cport: HWND,
    pf_cmb_distro: HWND,
    pf_chk_autoip: HWND,
    pf_chk_fw: HWND,
    pf_rules_list: HWND,
    pf_active_list: HWND,

    // .wslconfig controls
    cfg_txt_memory: HWND,
    cfg_txt_procs: HWND,
    cfg_txt_swap: HWND,
    cfg_cmb_reclaim: HWND,
    cfg_cmb_netmode: HWND,
    cfg_txt_raw: HWND,

    // Backup controls
    bk_cmb_exp_distro: HWND,
    bk_txt_exp_path: HWND,
    bk_txt_imp_name: HWND,
    bk_txt_imp_loc: HWND,
    bk_txt_imp_tar: HWND,
    bk_log_list: HWND,

    // Settings controls
    set_chk_startup: HWND,
    set_chk_boot_minimized: HWND,
    set_lbl_startup_status: HWND,
    set_chk_close_to_tray: HWND,
    set_chk_min_to_tray: HWND,
    set_chk_tray_notify: HWND,
    set_cmb_theme: HWND,
    set_distro_list: HWND,
    set_chk_autocache: HWND,
    set_txt_threshold: HWND,
    set_txt_interval: HWND,
    set_log_list: HWND,
    set_chk_keep_awake: HWND,
    set_txt_low_disk: HWND,
    set_txt_webhook: HWND,
    set_chk_autobackup: HWND,
    set_txt_ab_hours: HWND,
    set_txt_ab_keep: HWND,
    set_txt_ab_dir: HWND,

    // Docker controls
    dk_cmb_distro: HWND,
    dk_chk_only_running: HWND,
    dk_lbl_summary: HWND,
    dk_list: HWND,

    // Remote Access (SSH / SFTP) controls
    rem_cmb_distro: HWND,
    rem_txt_port: HWND,
    rem_chk_allow_pw: HWND,
    rem_lbl_status: HWND,
    rem_txt_cmd: HWND,
    rem_lbl_win_status: HWND,
    rem_lbl_ts_status: HWND,
    rem_txt_cli_name: HWND,
    rem_txt_cli_host: HWND,
    rem_txt_cli_port: HWND,
    rem_txt_cli_user: HWND,
    rem_txt_cli_key: HWND,
    rem_cli_list: HWND,

    // WSL Power Tools controls
    tl_cmb_distro: HWND,
    tl_txt_new_name: HWND,
    tl_txt_target_dir: HWND,
    tl_txt_conf: HWND,
    tl_txt_cmd: HWND,
    tl_chk_root: HWND,
    tl_txt_output: HWND,

    // Ports & Systemd controls
    ps_cmb_distro: HWND,
    ps_lbl_port_summary: HWND,
    ps_port_list: HWND,
    ps_chk_important: HWND,
    ps_lbl_svc_summary: HWND,
    ps_svc_list: HWND,

    // Stack Provisioning controls
    pv_cmb_distro: HWND,
    pv_lbl_summary: HWND,
    pv_list: HWND,

    // Multi-PC Cluster controls
    cl_txt_port: HWND,
    cl_chk_autostart: HWND,
    cl_lbl_agent_status: HWND,
    cl_node_list: HWND,
    cl_cmb_distro: HWND,
    cl_dk_list: HWND,
    cl_txt_cmd: HWND,
    cl_txt_output: HWND,
}

pub fn run_app(start_minimized: bool, activate_msg_id: u32) {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
        };
        InitCommonControlsEx(&icc);

        let hinst = GetModuleHandleW(null());
        let class_name = to_wide("WSLManager_Rust_MainWnd");
        let brush_bg = CreateSolidBrush(rgb(243, 244, 246));

        let wc = WNDCLASSW {
            lpfnWndProc: Some(main_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: brush_bg,
            lpszClassName: class_name.as_ptr(),
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let title = to_wide("WSL Manager");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            140,
            90,
            1160,
            740,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            DeleteObject(brush_bg);
            return;
        }

        apply_square_corners(hwnd);

        let icon_app = load_hicon_from_ico_bytes(APP_ICO_BYTES, 32);
        let icon_running = load_hicon_from_ico_bytes(TRAY_RUNNING_ICO_BYTES, 16);
        let icon_stopped = load_hicon_from_ico_bytes(TRAY_STOPPED_ICO_BYTES, 16);

        if !icon_app.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, icon_app as LPARAM);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, icon_app as LPARAM);
        }

        let font_face = to_wide("Malgun Gothic");
        let mono_face = to_wide("Consolas");
        let font_normal = CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr());
        let font_bold = CreateFontW(-13, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr());
        let font_title = CreateFontW(-18, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr());
        let font_kpi_val = CreateFontW(-22, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr());
        let font_small = CreateFontW(-11, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr());
        let font_mono = CreateFontW(-13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, mono_face.as_ptr());

        let settings = SettingsService::new();
        let initial_theme = ThemePalette::from_mode(&settings.current().theme_mode);
        let wsl_config = WslConfigService::new();
        let wsl_cli = WslCliService::new();
        let monitor = ResourceMonitor::new(wsl_config.clone());
        let port_forward = PortForwardService::new(wsl_cli.clone(), wsl_config.clone(), settings.clone());
        let automation = AutomationService::new(wsl_cli.clone(), settings.clone());
        let remote_access = RemoteAccessService::new(wsl_cli.clone(), wsl_config.clone());
        let cluster_agent = ClusterAgent::new(
            wsl_cli.clone(),
            monitor.clone(),
            remote_access.clone(),
            settings.clone(),
        );
        let _ = cluster_agent.ensure_token();
        if settings.current().cluster_agent_enabled {
            let p = settings.current().cluster_agent_port;
            let _ = cluster_agent.start(p, false);
        }
        let events = Arc::new(Mutex::new(VecDeque::new()));

        let initial_rules = settings.current().port_mapping_rules;
        let initial_ssh_profiles = settings.get_ssh_profiles();
        let initial_cluster_nodes = settings.get_cluster_nodes();
        let maintenance_stop = Arc::new(AtomicBool::new(false));
        set_keep_awake(settings.current().keep_awake_enabled);
        let priv_text = if is_administrator() {
            "관리자 권한 · Rust Native"
        } else {
            "일반 사용자 모드 (UAC 자동 분리) · Rust Native"
        }
        .to_string();

        let mut state = Box::new(AppState {
            hwnd,
            activate_msg_id,
            allow_close: false,
            active_page: 0,
            is_syncing_cfg: false,
            last_vmmem_running: None,
            is_any_wsl_running: false,
            settings,
            wsl_config,
            wsl_cli,
            monitor,
            port_forward,
            automation,
            remote_access,
            cluster_agent,
            maintenance_stop,
            events,
            distros: Vec::new(),
            tray_menu_distros: Vec::new(),
            tray_menu_docker: Vec::new(),
            docker_containers: Vec::new(),
            docker_visible_indices: Vec::new(),
            docker_runtime: "docker".to_string(),
            manual_rules: initial_rules,
            active_proxies: Vec::new(),
            auto_synced_ports: Vec::new(),
            ssh_profiles: initial_ssh_profiles,
            last_remote_status: None,
            listening_ports: Vec::new(),
            systemd_services: Vec::new(),
            systemd_visible_indices: Vec::new(),
            stack_statuses: HashMap::new(),
            cluster_nodes: initial_cluster_nodes,
            cluster_snapshots: HashMap::new(),
            cluster_remote_docker: Vec::new(),
            status_text: "준비 완료".to_string(),
            privilege_text: priv_text,
            total_disk_text: "0.0 GB".to_string(),
            host_free_text: String::new(),
            theme: initial_theme,
            icon_app,
            icon_running,
            icon_stopped,
            font_normal,
            font_bold,
            font_title,
            font_kpi_val,
            font_small,
            font_mono,
            brush_bg,
            brush_sidebar: CreateSolidBrush(initial_theme.sidebar),
            brush_card: CreateSolidBrush(initial_theme.card),
            nav_buttons: [null_mut(); 11],
            page_controls: [
                Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(),
                Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(),
                Vec::new(),
            ],
            dash_list: null_mut(),
            dash_btn_refresh: null_mut(),
            dash_btn_dropall: null_mut(),
            dash_btn_shutdown: null_mut(),
            dash_btn_add: null_mut(),
            dash_btn_term: null_mut(),
            dash_btn_start: null_mut(),
            dash_btn_drop: null_mut(),
            dash_btn_terminate: null_mut(),
            dash_btn_delete: null_mut(),
            dash_btn_explorer: null_mut(),
            dash_btn_vscode: null_mut(),
            dash_btn_copyip: null_mut(),
            dash_btn_setdefault: null_mut(),
            dash_btn_compact: null_mut(),
            pf_chk_mirrored: null_mut(),
            pf_chk_autosync: null_mut(),
            pf_cmb_autosync_distro: null_mut(),
            pf_lbl_synced_ports: null_mut(),
            pf_cmb_proto: null_mut(),
            pf_txt_laddr: null_mut(),
            pf_txt_lport: null_mut(),
            pf_txt_cport: null_mut(),
            pf_cmb_distro: null_mut(),
            pf_chk_autoip: null_mut(),
            pf_chk_fw: null_mut(),
            pf_rules_list: null_mut(),
            pf_active_list: null_mut(),
            cfg_txt_memory: null_mut(),
            cfg_txt_procs: null_mut(),
            cfg_txt_swap: null_mut(),
            cfg_cmb_reclaim: null_mut(),
            cfg_cmb_netmode: null_mut(),
            cfg_txt_raw: null_mut(),
            bk_cmb_exp_distro: null_mut(),
            bk_txt_exp_path: null_mut(),
            bk_txt_imp_name: null_mut(),
            bk_txt_imp_loc: null_mut(),
            bk_txt_imp_tar: null_mut(),
            bk_log_list: null_mut(),
            set_chk_startup: null_mut(),
            set_chk_boot_minimized: null_mut(),
            set_lbl_startup_status: null_mut(),
            set_chk_close_to_tray: null_mut(),
            set_chk_min_to_tray: null_mut(),
            set_chk_tray_notify: null_mut(),
            set_cmb_theme: null_mut(),
            set_distro_list: null_mut(),
            set_chk_autocache: null_mut(),
            set_txt_threshold: null_mut(),
            set_txt_interval: null_mut(),
            set_log_list: null_mut(),
            set_chk_keep_awake: null_mut(),
            set_txt_low_disk: null_mut(),
            set_txt_webhook: null_mut(),
            set_chk_autobackup: null_mut(),
            set_txt_ab_hours: null_mut(),
            set_txt_ab_keep: null_mut(),
            set_txt_ab_dir: null_mut(),
            dk_cmb_distro: null_mut(),
            dk_chk_only_running: null_mut(),
            dk_lbl_summary: null_mut(),
            dk_list: null_mut(),
            rem_cmb_distro: null_mut(),
            rem_txt_port: null_mut(),
            rem_chk_allow_pw: null_mut(),
            rem_lbl_status: null_mut(),
            rem_txt_cmd: null_mut(),
            rem_lbl_win_status: null_mut(),
            rem_lbl_ts_status: null_mut(),
            rem_txt_cli_name: null_mut(),
            rem_txt_cli_host: null_mut(),
            rem_txt_cli_port: null_mut(),
            rem_txt_cli_user: null_mut(),
            rem_txt_cli_key: null_mut(),
            rem_cli_list: null_mut(),
            tl_cmb_distro: null_mut(),
            tl_txt_new_name: null_mut(),
            tl_txt_target_dir: null_mut(),
            tl_txt_conf: null_mut(),
            tl_txt_cmd: null_mut(),
            tl_chk_root: null_mut(),
            tl_txt_output: null_mut(),
            ps_cmb_distro: null_mut(),
            ps_lbl_port_summary: null_mut(),
            ps_port_list: null_mut(),
            ps_chk_important: null_mut(),
            ps_lbl_svc_summary: null_mut(),
            ps_svc_list: null_mut(),
            pv_cmb_distro: null_mut(),
            pv_lbl_summary: null_mut(),
            pv_list: null_mut(),
            cl_txt_port: null_mut(),
            cl_chk_autostart: null_mut(),
            cl_lbl_agent_status: null_mut(),
            cl_node_list: null_mut(),
            cl_cmb_distro: null_mut(),
            cl_dk_list: null_mut(),
            cl_txt_cmd: null_mut(),
            cl_txt_output: null_mut(),
        });

        build_all_controls(&mut state, hinst);
        apply_theme(&mut state, initial_theme);
        load_wslconfig_into_ui(&mut state);
        load_settings_into_ui(&mut state);
        refresh_manual_rules_listview(&state);
        refresh_ssh_profiles_listview(&state);
        refresh_provision_listview(&state);
        refresh_cluster_nodes_listview(&state);
        update_cluster_agent_label(&state);
        switch_page(&mut state, 0);

        let state_ptr = Box::into_raw(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        // Register System Tray Icon
        add_tray_icon(&*state_ptr);

        // Start Background Resource Monitor (1s active / 5s minimized)
        (*state_ptr).monitor.set_dashboard_active(!start_minimized);
        {
            let hwnd_val = hwnd as usize;
            let ev_q = (*state_ptr).events.clone();
            let auto_svc = (*state_ptr).automation.clone();
            (*state_ptr).monitor.start_thread(move |sample| {
                push_ui_event(hwnd_val, &ev_q, UiEvent::Sample(sample));
                if let Some(log_line) = auto_svc.check_auto_cache_cleanup(sample) {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(log_line));
                }
            });
        }

        // Start Background NAT 1:1 Auto Port Sync Loop
        {
            let hwnd_val = hwnd as usize;
            let ev_q = (*state_ptr).events.clone();
            let pf = (*state_ptr).port_forward.clone();
            (*state_ptr).port_forward.start_auto_sync_thread(move |msg| {
                let ports = pf.auto_synced_ports();
                push_ui_event(hwnd_val, &ev_q, UiEvent::AutoPortsUpdated(ports, msg));
            });
        }

        // Start Background Maintenance Watcher (Low Disk Alert, Scheduled Backup, Keep-Awake, Boot SSH Recovery)
        {
            let hwnd_val = hwnd as usize;
            let ev_q = (*state_ptr).events.clone();
            start_maintenance_watcher(
                (*state_ptr).settings.clone(),
                (*state_ptr).wsl_cli.clone(),
                (*state_ptr).remote_access.clone(),
                (*state_ptr).maintenance_stop.clone(),
                move |title, body| {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(format!("{}: {}", title, body)));
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify(title, body));
                },
            );
        }

        // Initial async distro refresh + startup auto-start distros
        spawn_refresh_distros(&*state_ptr);
        {
            let hwnd_val = hwnd as usize;
            let ev_q = (*state_ptr).events.clone();
            let auto_svc = (*state_ptr).automation.clone();
            let cli = (*state_ptr).wsl_cli.clone();
            std::thread::spawn(move || {
                let logs = auto_svc.ensure_auto_start_distros("앱 시작");
                if !logs.is_empty() {
                    for l in logs {
                        push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(l));
                    }
                    let d = cli.get_distros(true);
                    push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(d));
                }
            });
        }

        layout_controls(&*state_ptr);
        if !start_minimized {
            ShowWindow(hwnd, SW_SHOW);
        } else {
            let _ = K32EmptyWorkingSet(GetCurrentProcess());
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Clean shutdown
        let final_state = Box::from_raw(state_ptr);
        final_state.maintenance_stop.store(true, Ordering::Relaxed);
        set_keep_awake(false);
        final_state.monitor.stop();
        final_state.port_forward.stop();
        final_state.cluster_agent.stop(false);
        final_state.wsl_cli.kill_all_keepers();
        remove_tray_icon(&final_state);

        if !final_state.icon_app.is_null() { DestroyIcon(final_state.icon_app); }
        if !final_state.icon_running.is_null() { DestroyIcon(final_state.icon_running); }
        if !final_state.icon_stopped.is_null() { DestroyIcon(final_state.icon_stopped); }
        DeleteObject(final_state.font_normal);
        DeleteObject(final_state.font_bold);
        DeleteObject(final_state.font_title);
        DeleteObject(final_state.font_kpi_val);
        DeleteObject(final_state.font_small);
        DeleteObject(final_state.font_mono);
        DeleteObject(final_state.brush_bg);
        DeleteObject(final_state.brush_sidebar);
        DeleteObject(final_state.brush_card);
    }
}

fn push_ui_event(hwnd_val: usize, queue: &Arc<Mutex<VecDeque<UiEvent>>>, ev: UiEvent) {
    queue.lock().unwrap().push_back(ev);
    unsafe {
        PostMessageW(hwnd_val as HWND, WM_UI_EVENT, 0, 0);
    }
}

fn spawn_refresh_distros(state: &AppState) {
    let hwnd_val = state.hwnd as usize;
    let ev_q = state.events.clone();
    let cli = state.wsl_cli.clone();
    std::thread::spawn(move || {
        let distros = cli.get_distros(true);
        push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(distros));
    });
}

unsafe fn build_all_controls(s: &mut AppState, hinst: *mut core::ffi::c_void) {
    let btn_cls = to_wide("BUTTON");
    let static_cls = to_wide("STATIC");
    let edit_cls = to_wide("EDIT");
    let combo_cls = to_wide("COMBOBOX");
    let lv_cls = to_wide("SysListView32");
    let lb_cls = to_wide("LISTBOX");

    let make_btn = |text: &str, id: usize, bold: bool| -> HWND {
        let h = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
            0, 0, 100, 28,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, (if bold { s.font_bold } else { s.font_normal }) as WPARAM, 1);
        h
    };
    let make_chk = |text: &str, id: usize| -> HWND {
        let h = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            0, 0, 260, 24,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, s.font_normal as WPARAM, 1);
        h
    };
    let make_lbl = |text: &str, bold: bool| -> HWND {
        let h = CreateWindowExW(
            0,
            static_cls.as_ptr(),
            to_wide(text).as_ptr(),
            WS_CHILD,
            0, 0, 200, 20,
            s.hwnd,
            null_mut(),
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, (if bold { s.font_bold } else { s.font_normal }) as WPARAM, 1);
        h
    };
    let make_edit = |id: usize, multiline: bool, mono: bool| -> HWND {
        let style = if multiline {
            WS_CHILD | WS_TABSTOP | WS_BORDER | WS_VSCROLL | WS_HSCROLL | (ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL | ES_AUTOHSCROLL) as u32
        } else {
            WS_CHILD | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32
        };
        let h = CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            null(),
            style,
            0, 0, 120, 26,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, (if mono { s.font_mono } else { s.font_normal }) as WPARAM, 1);
        h
    };
    let make_combo = |id: usize| -> HWND {
        let h = CreateWindowExW(
            0,
            combo_cls.as_ptr(),
            null(),
            WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            0, 0, 160, 200,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, s.font_normal as WPARAM, 1);
        h
    };
    let make_listview = |id: usize, checkboxes: bool| -> HWND {
        let h = CreateWindowExW(
            0,
            lv_cls.as_ptr(),
            null(),
            WS_CHILD | WS_BORDER | WS_TABSTOP | (LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS) as u32,
            0, 0, 400, 180,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, s.font_normal as WPARAM, 1);
        let mut ex = LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER;
        if checkboxes {
            ex |= LVS_EX_CHECKBOXES;
        }
        SendMessageW(h, LVM_SETEXTENDEDLISTVIEWSTYLE, ex as WPARAM, ex as LPARAM);
        h
    };
    let make_listbox = |id: usize| -> HWND {
        let h = CreateWindowExW(
            0,
            lb_cls.as_ptr(),
            null(),
            WS_CHILD | WS_BORDER | WS_VSCROLL | WS_TABSTOP,
            0, 0, 400, 140,
            s.hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(h, WM_SETFONT, s.font_mono as WPARAM, 1);
        h
    };

    // === Left Sidebar Navigation ===
    let nav_titles = [
        ("대시보드", ID_NAV_DASHBOARD),
        ("네트워크 · 포트", ID_NAV_PORT),
        (".wslconfig 편집", ID_NAV_CONFIG),
        ("백업 · 복원", ID_NAV_BACKUP),
        ("자동화 · 설정", ID_NAV_SETTINGS),
        ("Docker 서비스", ID_NAV_DOCKER),
        ("SSH · SFTP 원격", ID_NAV_REMOTE),
        ("WSL 고급 도구", ID_NAV_TOOLS),
        ("포트 · 서비스", ID_NAV_PORTSVC),
        ("스택 프로비저닝", ID_NAV_PROVISION),
        ("멀티 PC 관리", ID_NAV_CLUSTER),
    ];
    for (i, (label, id)) in nav_titles.iter().enumerate() {
        let b = make_btn(label, *id, i == 0);
        ShowWindow(b, SW_SHOW);
        s.nav_buttons[i] = b;
    }

    // === PAGE 0: Dashboard ===
    s.dash_btn_refresh = make_btn("새로고침", ID_DASH_REFRESH, false);
    s.dash_btn_dropall = make_btn("페이지 캐시 정리", ID_DASH_DROPCACHE_ALL, false);
    s.dash_btn_shutdown = make_btn("전체 WSL 종료", ID_DASH_SHUTDOWN_ALL, false);
    s.dash_btn_add = make_btn("+ 배포판 추가", ID_DASH_ADD_DISTRO, true);
    s.dash_btn_term = make_btn("터미널", ID_DASH_TERM, false);
    s.dash_btn_start = make_btn("시작", ID_DASH_START, false);
    s.dash_btn_drop = make_btn("캐시 정리", ID_DASH_DROPCACHE, false);
    s.dash_btn_terminate = make_btn("종료", ID_DASH_TERMINATE, false);
    s.dash_btn_delete = make_btn("삭제", ID_DASH_DELETE, false);
    s.dash_btn_explorer = make_btn("탐색기", ID_DASH_EXPLORER, false);
    s.dash_btn_vscode = make_btn("VS Code", ID_DASH_VSCODE, false);
    s.dash_btn_copyip = make_btn("IP 복사", ID_DASH_COPY_IP, false);
    s.dash_btn_setdefault = make_btn("기본 지정", ID_DASH_SET_DEFAULT, false);
    s.dash_btn_compact = make_btn("VHDX 디스크 압축 (UAC)", ID_DASH_COMPACT_VHDX, true);
    s.dash_list = make_listview(ID_DASH_LIST, false);
    lv_add_col(s.dash_list, 0, "상태", 92);
    lv_add_col(s.dash_list, 1, "배포판 이름", 220);
    lv_add_col(s.dash_list, 2, "버전", 56);
    lv_add_col(s.dash_list, 3, "내부 IP", 125);
    lv_add_col(s.dash_list, 4, "디스크 용량 (VHDX / 실사용)", 260);
    s.page_controls[0].extend([
        s.dash_btn_refresh,
        s.dash_btn_dropall,
        s.dash_btn_shutdown,
        s.dash_btn_add,
        s.dash_btn_term,
        s.dash_btn_start,
        s.dash_btn_drop,
        s.dash_btn_terminate,
        s.dash_btn_delete,
        s.dash_btn_explorer,
        s.dash_btn_vscode,
        s.dash_btn_copyip,
        s.dash_btn_setdefault,
        s.dash_btn_compact,
        s.dash_list,
    ]);

    // === PAGE 1: Port Forward ===
    let pf_lbl_mode_a = make_lbl("방식 A: Mirrored 네트워킹 모드 (Windows 11 22H2+ 권장)", true);
    s.pf_chk_mirrored = make_chk("networkingMode=mirrored 활성화 (localhost 1:1 자동 공유)", ID_PF_MIRRORED);
    let pf_btn_restart = make_btn("WSL 재시작 적용", ID_PF_RESTART_WSL, false);

    let pf_lbl_mode_b = make_lbl("방식 B: NAT 환경 1:1 포트 자동 동기화 (ss -tlnH 스캔)", true);
    s.pf_chk_autosync = make_chk("10초 주기 자동 동기화 활성화", ID_PF_AUTOSYNC_CHK);
    s.pf_cmb_autosync_distro = make_combo(ID_PF_AUTOSYNC_DISTRO);
    let pf_btn_sync_now = make_btn("지금 스캔/동기화 (UAC)", ID_PF_AUTOSYNC_NOW, false);
    let pf_btn_sync_clear = make_btn("자동 규칙 정리", ID_PF_AUTOSYNC_CLEAR, false);
    s.pf_lbl_synced_ports = make_lbl("현재 자동 동기화 포트: 없음", false);

    let pf_lbl_manual = make_lbl("수동 포트 포워딩 규칙 (NAT 모드 · IP 자동 추종 & 방화벽 허용)", true);
    s.pf_cmb_proto = make_combo(ID_PF_PROTO);
    SendMessageW(s.pf_cmb_proto, CB_ADDSTRING, 0, to_wide("tcp").as_ptr() as LPARAM);
    SendMessageW(s.pf_cmb_proto, CB_ADDSTRING, 0, to_wide("udp").as_ptr() as LPARAM);
    SendMessageW(s.pf_cmb_proto, CB_SETCURSEL, 0, 0);

    s.pf_txt_laddr = make_edit(ID_PF_LADDR, false, false);
    SetWindowTextW(s.pf_txt_laddr, to_wide("0.0.0.0").as_ptr());
    s.pf_txt_lport = make_edit(ID_PF_LPORT, false, false);
    SetWindowTextW(s.pf_txt_lport, to_wide("8080").as_ptr());
    s.pf_txt_cport = make_edit(ID_PF_CPORT, false, false);
    SetWindowTextW(s.pf_txt_cport, to_wide("8080").as_ptr());
    s.pf_cmb_distro = make_combo(ID_PF_DISTRO);
    s.pf_chk_autoip = make_chk("IP 자동추종", ID_PF_AUTOIP);
    SendMessageW(s.pf_chk_autoip, BM_SETCHECK, 1, 0);
    s.pf_chk_fw = make_chk("방화벽 허용", ID_PF_FIREWALL);
    SendMessageW(s.pf_chk_fw, BM_SETCHECK, 1, 0);

    let pf_btn_add = make_btn("규칙 추가", ID_PF_ADD_RULE, false);
    let pf_btn_del = make_btn("선택 삭제", ID_PF_DEL_RULE, false);
    let pf_btn_apply = make_btn("IP 동기화 및 Windows 적용 (UAC)", ID_PF_APPLY_RULES, true);

    s.pf_rules_list = make_listview(ID_PF_RULES_LIST, false);
    lv_add_col(s.pf_rules_list, 0, "프로토콜", 65);
    lv_add_col(s.pf_rules_list, 1, "수신 주소", 100);
    lv_add_col(s.pf_rules_list, 2, "수신 포트", 75);
    lv_add_col(s.pf_rules_list, 3, "배포판", 130);
    lv_add_col(s.pf_rules_list, 4, "대상 IP", 120);
    lv_add_col(s.pf_rules_list, 5, "대상 포트", 75);
    lv_add_col(s.pf_rules_list, 6, "IP 자동", 65);
    lv_add_col(s.pf_rules_list, 7, "방화벽", 65);

    let pf_lbl_active = make_lbl("현재 Windows netsh portproxy 활성 목록 (v4tov4)", true);
    let pf_btn_ref_proxies = make_btn("활성 규칙 조회", ID_PF_REFRESH_PROXIES, false);
    s.pf_active_list = make_listview(ID_PF_ACTIVE_LIST, false);
    lv_add_col(s.pf_active_list, 0, "수신 주소", 180);
    lv_add_col(s.pf_active_list, 1, "수신 포트", 120);
    lv_add_col(s.pf_active_list, 2, "대상 주소", 180);
    lv_add_col(s.pf_active_list, 3, "대상 포트", 120);

    s.page_controls[1].extend([
        pf_lbl_mode_a, s.pf_chk_mirrored, pf_btn_restart,
        pf_lbl_mode_b, s.pf_chk_autosync, s.pf_cmb_autosync_distro, pf_btn_sync_now, pf_btn_sync_clear, s.pf_lbl_synced_ports,
        pf_lbl_manual, s.pf_cmb_proto, s.pf_txt_laddr, s.pf_txt_lport, s.pf_txt_cport, s.pf_cmb_distro, s.pf_chk_autoip, s.pf_chk_fw,
        pf_btn_add, pf_btn_del, pf_btn_apply, s.pf_rules_list,
        pf_lbl_active, pf_btn_ref_proxies, s.pf_active_list,
    ]);

    // === PAGE 2: .wslconfig Editor ===
    let cfg_lbl_path = make_lbl(&format!("대상 파일: {}", s.wsl_config.config_path_string()), false);
    let cfg_lbl_mem = make_lbl("최대 메모리 (memory, 예: 6GB):", true);
    s.cfg_txt_memory = make_edit(ID_CFG_MEMORY, false, false);
    let cfg_lbl_cpu = make_lbl(&format!("CPU 코어 수 (processors, 1~{}):", logical_cpu_count()), true);
    s.cfg_txt_procs = make_edit(ID_CFG_PROCS, false, false);
    let cfg_lbl_swap = make_lbl("스왑 용량 (swap, 예: 2GB):", true);
    s.cfg_txt_swap = make_edit(ID_CFG_SWAP, false, false);
    let cfg_lbl_rec = make_lbl("자동 메모리 회수 (autoMemoryReclaim):", true);
    s.cfg_cmb_reclaim = make_combo(ID_CFG_RECLAIM);
    for opt in ["disabled", "gradual", "dropcache"] {
        SendMessageW(s.cfg_cmb_reclaim, CB_ADDSTRING, 0, to_wide(opt).as_ptr() as LPARAM);
    }
    let cfg_lbl_net = make_lbl("네트워킹 모드 (networkingMode):", true);
    s.cfg_cmb_netmode = make_combo(ID_CFG_NETMODE);
    for opt in ["nat", "mirrored"] {
        SendMessageW(s.cfg_cmb_netmode, CB_ADDSTRING, 0, to_wide(opt).as_ptr() as LPARAM);
    }

    let cfg_lbl_raw = make_lbl("원본 .wslconfig 텍스트 (양방향 실시간 동기화 · 주석/커스텀 키 보존)", true);
    s.cfg_txt_raw = make_edit(ID_CFG_RAW, true, true);

    let cfg_btn_reload = make_btn("다시 불러오기", ID_CFG_RELOAD, false);
    let cfg_btn_save = make_btn("저장", ID_CFG_SAVE, false);
    let cfg_btn_save_restart = make_btn("저장 및 WSL 재시작 (wsl --shutdown)", ID_CFG_SAVE_RESTART, true);

    s.page_controls[2].extend([
        cfg_lbl_path, cfg_lbl_mem, s.cfg_txt_memory, cfg_lbl_cpu, s.cfg_txt_procs,
        cfg_lbl_swap, s.cfg_txt_swap, cfg_lbl_rec, s.cfg_cmb_reclaim,
        cfg_lbl_net, s.cfg_cmb_netmode, cfg_lbl_raw, s.cfg_txt_raw,
        cfg_btn_reload, cfg_btn_save, cfg_btn_save_restart,
    ]);

    // === PAGE 3: Backup & Restore ===
    let bk_lbl_exp = make_lbl("배포판 백업 (wsl --export)", true);
    let bk_lbl_exp_d = make_lbl("대상 배포판:", false);
    s.bk_cmb_exp_distro = make_combo(ID_BK_EXP_DISTRO);
    let bk_lbl_exp_p = make_lbl("저장할 .tar 경로:", false);
    s.bk_txt_exp_path = make_edit(ID_BK_EXP_PATH, false, false);
    let bk_btn_exp_browse = make_btn("찾아보기", ID_BK_EXP_BROWSE, false);
    let bk_btn_exp_run = make_btn("백업 시작 (--export)", ID_BK_EXP_RUN, true);

    let bk_lbl_imp = make_lbl("배포판 복원 (wsl --import)", true);
    let bk_lbl_imp_n = make_lbl("새 배포판 이름:", false);
    s.bk_txt_imp_name = make_edit(ID_BK_IMP_NAME, false, false);
    let bk_lbl_imp_l = make_lbl("설치 폴더:", false);
    s.bk_txt_imp_loc = make_edit(ID_BK_IMP_LOC, false, false);
    let bk_btn_imp_loc_b = make_btn("폴더 선택", ID_BK_IMP_LOC_BROWSE, false);
    let bk_lbl_imp_t = make_lbl("백업 파일 (.tar):", false);
    s.bk_txt_imp_tar = make_edit(ID_BK_IMP_TAR, false, false);
    let bk_btn_imp_tar_b = make_btn("파일 선택", ID_BK_IMP_TAR_BROWSE, false);
    let bk_btn_imp_run = make_btn("복원 시작 (--import)", ID_BK_IMP_RUN, true);

    let bk_lbl_log = make_lbl("백업 / 복원 작업 로그", true);
    s.bk_log_list = make_listbox(ID_BK_LOG);

    s.page_controls[3].extend([
        bk_lbl_exp, bk_lbl_exp_d, s.bk_cmb_exp_distro, bk_lbl_exp_p, s.bk_txt_exp_path, bk_btn_exp_browse, bk_btn_exp_run,
        bk_lbl_imp, bk_lbl_imp_n, s.bk_txt_imp_name, bk_lbl_imp_l, s.bk_txt_imp_loc, bk_btn_imp_loc_b,
        bk_lbl_imp_t, s.bk_txt_imp_tar, bk_btn_imp_tar_b, bk_btn_imp_run,
        bk_lbl_log, s.bk_log_list,
    ]);

    // === PAGE 4: Automation & Settings ===
    let set_lbl_path = make_lbl(&format!("설정 파일: {}", s.settings.config_path_string()), false);
    let set_lbl_boot_hdr = make_lbl("Windows 시작 및 시스템 트레이 설정 (체크 시 즉시 적용)", true);
    s.set_chk_startup = make_chk("컴퓨터 시작 시 WSL Manager 무조건 자동 실행", ID_SET_STARTUP);
    s.set_chk_boot_minimized = make_chk("부팅 시 창 없이 트레이로 바로 시작 (--minimized)", ID_SET_BOOT_MINIMIZED);
    s.set_lbl_startup_status = make_lbl("시작프로그램 상태 확인 중...", false);
    s.set_chk_close_to_tray = make_chk("닫기(X) 클릭 시 종료 대신 트레이로 숨기기", ID_SET_CLOSE_TO_TRAY);
    s.set_chk_min_to_tray = make_chk("최소화(_) 클릭 시 트레이로 숨기기", ID_SET_MIN_TO_TRAY);
    s.set_chk_tray_notify = make_chk("시스템 트레이 알림(풍선) 표시", ID_SET_TRAY_NOTIFY);
    let set_btn_hide_now = make_btn("지금 트레이로 숨기기", ID_SET_HIDE_NOW, false);

    let set_lbl_auto = make_lbl("배포판 백그라운드 자동 기동 (앱 시작 및 절전 모드 해제 시)", true);
    let set_btn_run_auto = make_btn("자동 기동 지금 실행", ID_SET_RUN_AUTOSTART, false);
    s.set_distro_list = make_listview(ID_SET_DISTRO_LIST, true);
    lv_add_col(s.set_distro_list, 0, "자동 기동 배포판", 280);
    lv_add_col(s.set_distro_list, 1, "현재 상태", 120);

    let set_lbl_cache = make_lbl("자동 페이지 캐시 정리 (Auto Cache Reclaim)", true);
    s.set_chk_autocache = make_chk("자동 캐시 정리 활성화", ID_SET_AUTOCACHE);
    let set_lbl_thr = make_lbl("메모리 임계(%):", false);
    s.set_txt_threshold = make_edit(ID_SET_THRESHOLD, false, false);
    let set_lbl_int = make_lbl("정리 주기(분):", false);
    s.set_txt_interval = make_edit(ID_SET_INTERVAL, false, false);
    let set_btn_save = make_btn("설정 저장", ID_SET_SAVE, true);

    let set_lbl_ops = make_lbl("무인 서버 운영 · 알림(Discord/Telegram) · 예약 자동 백업", true);
    s.set_chk_keep_awake = make_chk("절전 모드 방지 (Keep-Awake)", ID_SET_KEEP_AWAKE);
    let set_lbl_low_disk = make_lbl("C: 부족 경고(GB):", false);
    s.set_txt_low_disk = make_edit(ID_SET_LOW_DISK, false, false);
    let set_lbl_wh = make_lbl("웹훅:", false);
    s.set_txt_webhook = make_edit(ID_SET_WEBHOOK_URL, false, true);
    let set_btn_wh_test = make_btn("웹훅 테스트", ID_SET_WEBHOOK_TEST, false);

    s.set_chk_autobackup = make_chk("예약 자동백업", ID_SET_AUTOBACKUP);
    let set_lbl_ab_h = make_lbl("주기(시간):", false);
    s.set_txt_ab_hours = make_edit(ID_SET_AB_HOURS, false, false);
    let set_lbl_ab_k = make_lbl("보관:", false);
    s.set_txt_ab_keep = make_edit(ID_SET_AB_KEEP, false, false);
    s.set_txt_ab_dir = make_edit(ID_SET_AB_DIR, false, true);
    let set_btn_ab_browse = make_btn("폴더...", ID_SET_AB_BROWSE, false);

    let set_lbl_log = make_lbl("자동화 활동 로그", true);
    s.set_log_list = make_listbox(ID_SET_LOG);
    let set_lbl_theme = make_lbl("앱 테마:", true);
    s.set_cmb_theme = make_combo(ID_SET_THEME);
    for opt in ["시스템 따라가기", "라이트 모드", "다크 모드"] {
        SendMessageW(s.set_cmb_theme, CB_ADDSTRING, 0, to_wide(opt).as_ptr() as LPARAM);
    }

    s.page_controls[4].extend([
        set_lbl_path,             // 0
        s.set_chk_startup,        // 1
        set_lbl_auto,             // 2
        set_btn_run_auto,         // 3
        s.set_distro_list,        // 4
        set_lbl_cache,            // 5
        s.set_chk_autocache,      // 6
        set_lbl_thr,              // 7
        s.set_txt_threshold,      // 8
        set_lbl_int,              // 9
        s.set_txt_interval,       // 10
        set_btn_save,             // 11
        set_lbl_log,              // 12
        s.set_log_list,           // 13
        set_lbl_theme,            // 14
        s.set_cmb_theme,          // 15
        set_lbl_boot_hdr,         // 16
        s.set_chk_boot_minimized, // 17
        s.set_lbl_startup_status, // 18
        s.set_chk_close_to_tray,  // 19
        s.set_chk_min_to_tray,    // 20
        s.set_chk_tray_notify,    // 21
        set_btn_hide_now,         // 22
        set_lbl_ops,              // 23
        s.set_chk_keep_awake,     // 24
        set_lbl_low_disk,         // 25
        s.set_txt_low_disk,       // 26
        set_lbl_wh,               // 27
        s.set_txt_webhook,        // 28
        set_btn_wh_test,          // 29
        s.set_chk_autobackup,     // 30
        set_lbl_ab_h,             // 31
        s.set_txt_ab_hours,       // 32
        set_lbl_ab_k,             // 33
        s.set_txt_ab_keep,        // 34
        s.set_txt_ab_dir,         // 35
        set_btn_ab_browse,        // 36
    ]);

    // === PAGE 5: Docker Services ===
    let dk_lbl_distro = make_lbl("대상 배포판:", false);
    s.dk_cmb_distro = make_combo(ID_DK_DISTRO);
    s.dk_chk_only_running = make_chk("실행 중인 컨테이너만 보기", ID_DK_ONLY_RUNNING);
    SendMessageW(s.dk_chk_only_running, BM_SETCHECK, 1, 0);
    let dk_btn_refresh = make_btn("새로고침", ID_DK_REFRESH, false);
    s.dk_lbl_summary = make_lbl("Docker 서비스 조회 대기 중...", false);

    let dk_btn_start = make_btn("시작", ID_DK_START, false);
    let dk_btn_stop = make_btn("중지", ID_DK_STOP, false);
    let dk_btn_restart = make_btn("재시작", ID_DK_RESTART, false);
    let dk_btn_logs = make_btn("로그 보기", ID_DK_LOGS, false);
    let dk_btn_shell = make_btn("셸 접속", ID_DK_SHELL, false);
    let dk_btn_browser = make_btn("브라우저 열기", ID_DK_BROWSER, true);
    let dk_btn_remove = make_btn("삭제", ID_DK_REMOVE, false);
    let dk_btn_stack_start = make_btn("스택 전체 시작", ID_DK_STACK_START, false);
    let dk_btn_stack_stop = make_btn("스택 전체 중지", ID_DK_STACK_STOP, false);
    let dk_btn_stats = make_btn("리소스 측정 (stats)", ID_DK_STATS, false);
    let dk_btn_prune = make_btn("미사용 용량 정리 (prune)", ID_DK_PRUNE, false);

    s.dk_list = make_listview(ID_DK_LIST, false);
    lv_add_col(s.dk_list, 0, "상태", 82);
    lv_add_col(s.dk_list, 1, "컨테이너 이름", 175);
    lv_add_col(s.dk_list, 2, "프로젝트", 118);
    lv_add_col(s.dk_list, 3, "이미지", 160);
    lv_add_col(s.dk_list, 4, "포트", 125);
    lv_add_col(s.dk_list, 5, "CPU / RAM", 118);
    lv_add_col(s.dk_list, 6, "상태 상세", 140);

    s.page_controls[5].extend([
        dk_lbl_distro, s.dk_cmb_distro, s.dk_chk_only_running, dk_btn_refresh, s.dk_lbl_summary,
        dk_btn_start, dk_btn_stop, dk_btn_restart, dk_btn_logs, dk_btn_shell, dk_btn_browser, dk_btn_remove,
        s.dk_list, dk_btn_stack_start, dk_btn_stack_stop, dk_btn_stats, dk_btn_prune,
    ]);

    // === PAGE 6: Remote Access (SSH / SFTP Host & Client) ===
    let rem_hdr1 = make_lbl("[1] 다른 PC에서 이 PC(WSL)로 SSH · SFTP 접속 열기 (원클릭 자동 세팅)", true);
    let rem_lbl_d = make_lbl("배포판:", false);
    s.rem_cmb_distro = make_combo(ID_REM_DISTRO);
    let rem_lbl_p = make_lbl("포트:", false);
    s.rem_txt_port = make_edit(ID_REM_PORT, false, true);
    let saved_port = s.settings.current().ssh_host_port;
    SetWindowTextW(s.rem_txt_port, to_wide(&saved_port.to_string()).as_ptr());
    s.rem_chk_allow_pw = make_chk("비밀번호 로그인 허용", ID_REM_ALLOW_PW);
    SendMessageW(s.rem_chk_allow_pw, BM_SETCHECK, 1, 0);
    let rem_btn_refresh = make_btn("상태 점검", ID_REM_REFRESH, false);
    let rem_btn_setup = make_btn("WSL SSH/SFTP 원클릭 열기", ID_REM_SETUP_WSL, true);
    let rem_btn_stop = make_btn("중지 / 닫기", ID_REM_STOP_WSL, false);

    s.rem_lbl_status = make_lbl("상태 확인 중...", false);
    s.rem_txt_cmd = make_edit(ID_REM_CMD_VIEW, false, true);
    let rem_btn_copy_ssh = make_btn("SSH 복사", ID_REM_COPY_SSH, false);
    let rem_btn_copy_sftp = make_btn("SFTP 복사", ID_REM_COPY_SFTP, false);
    let rem_btn_key_file = make_btn("공개키(.pub) 등록", ID_REM_ADD_KEY_FILE, false);
    let rem_btn_key_clip = make_btn("클립보드 키 등록", ID_REM_ADD_KEY_CLIP, false);

    s.rem_lbl_win_status = make_lbl("Windows 자체 OpenSSH 서버 (포트 22): 확인 중...", false);
    let rem_btn_win_on = make_btn("Win OpenSSH 설치·시작", ID_REM_WIN_ENABLE, false);
    let rem_btn_win_off = make_btn("Win SSH 중지", ID_REM_WIN_DISABLE, false);
    let rem_btn_win_copy = make_btn("Win SSH 복사", ID_REM_WIN_COPY, false);

    s.rem_lbl_ts_status = make_lbl("Tailscale (외부망 접속): 확인 중...", false);
    let rem_btn_ts_setup = make_btn("Tailscale 설치·로그인", ID_REM_TS_SETUP, true);
    let rem_btn_ts_ssh = make_btn("TS SSH 복사", ID_REM_TS_COPY_SSH, false);
    let rem_btn_ts_sftp = make_btn("TS SFTP 복사", ID_REM_TS_COPY_SFTP, false);

    let rem_hdr2 = make_lbl("[2] 다른 PC / 리눅스 서버로 접속하기 (SSH · SFTP · SCP 클라이언트)", true);
    s.rem_txt_cli_name = make_edit(ID_REM_CLI_NAME, false, false);
    SetWindowTextW(s.rem_txt_cli_name, to_wide("내 서버").as_ptr());
    s.rem_txt_cli_host = make_edit(ID_REM_CLI_HOST, false, true);
    SetWindowTextW(s.rem_txt_cli_host, to_wide("192.168.0.10").as_ptr());
    s.rem_txt_cli_port = make_edit(ID_REM_CLI_PORT, false, true);
    SetWindowTextW(s.rem_txt_cli_port, to_wide("22").as_ptr());
    s.rem_txt_cli_user = make_edit(ID_REM_CLI_USER, false, true);
    SetWindowTextW(s.rem_txt_cli_user, to_wide("ubuntu").as_ptr());
    s.rem_txt_cli_key = make_edit(ID_REM_CLI_KEY, false, true);
    let rem_btn_key_browse = make_btn("키...", ID_REM_CLI_KEY_BROWSE, false);
    let rem_btn_cli_add = make_btn("+ 추가", ID_REM_CLI_ADD, true);
    let rem_btn_cli_imp = make_btn("~/.ssh/config", ID_REM_CLI_IMPORT, false);

    let rem_btn_cli_ssh = make_btn("SSH 터미널 열기", ID_REM_CLI_SSH, true);
    let rem_btn_cli_sftp = make_btn("SFTP 열기", ID_REM_CLI_SFTP, false);
    let rem_btn_cli_up = make_btn("파일 업로드(SCP)", ID_REM_CLI_UPLOAD, false);
    let rem_btn_cli_down = make_btn("파일 다운로드(SCP)", ID_REM_CLI_DOWNLOAD, false);
    let rem_btn_cli_del = make_btn("선택 삭제", ID_REM_CLI_DEL, false);

    s.rem_cli_list = make_listview(ID_REM_CLI_LIST, false);
    lv_add_col(s.rem_cli_list, 0, "이름", 145);
    lv_add_col(s.rem_cli_list, 1, "그룹", 95);
    lv_add_col(s.rem_cli_list, 2, "호스트 / IP", 180);
    lv_add_col(s.rem_cli_list, 3, "포트", 62);
    lv_add_col(s.rem_cli_list, 4, "사용자", 110);
    lv_add_col(s.rem_cli_list, 5, "SSH 개인키 경로", 240);

    s.page_controls[6].extend([
        rem_hdr1, rem_lbl_d, s.rem_cmb_distro, rem_lbl_p, s.rem_txt_port, s.rem_chk_allow_pw,
        rem_btn_refresh, rem_btn_setup, rem_btn_stop,
        s.rem_lbl_status, s.rem_txt_cmd, rem_btn_copy_ssh, rem_btn_copy_sftp, rem_btn_key_file, rem_btn_key_clip,
        s.rem_lbl_win_status, rem_btn_win_on, rem_btn_win_off, rem_btn_win_copy,
        s.rem_lbl_ts_status, rem_btn_ts_setup, rem_btn_ts_ssh, rem_btn_ts_sftp,
        rem_hdr2, s.rem_txt_cli_name, s.rem_txt_cli_host, s.rem_txt_cli_port, s.rem_txt_cli_user,
        s.rem_txt_cli_key, rem_btn_key_browse, rem_btn_cli_add, rem_btn_cli_imp,
        rem_btn_cli_ssh, rem_btn_cli_sftp, rem_btn_cli_up, rem_btn_cli_down, rem_btn_cli_del,
        s.rem_cli_list,
    ]);

    // === PAGE 7: WSL Power Tools ===
    let tl_hdr1 = make_lbl("[1] 배포판 이동(다른 드라이브) · 복제 · 비밀번호 · WSL 런타임 관리", true);
    let tl_lbl_d = make_lbl("대상 배포판:", false);
    s.tl_cmb_distro = make_combo(ID_TL_DISTRO);
    let tl_btn_passwd = make_btn("비밀번호 변경", ID_TL_PASSWD, false);
    let tl_btn_status = make_btn("WSL 상태 조회", ID_TL_WSL_STATUS, false);
    let tl_btn_update = make_btn("WSL 업데이트", ID_TL_WSL_UPDATE, false);
    let tl_btn_ver2 = make_btn("기본 WSL2 설정", ID_TL_WSL_VER2, false);

    let tl_lbl_name = make_lbl("복제 시 새 이름:", false);
    s.tl_txt_new_name = make_edit(ID_TL_NEW_NAME, false, false);
    let tl_lbl_dir = make_lbl("이동/복제 대상 폴더:", false);
    s.tl_txt_target_dir = make_edit(ID_TL_TARGET_DIR, false, true);
    let tl_btn_browse = make_btn("폴더...", ID_TL_DIR_BROWSE, false);
    let tl_btn_move = make_btn("VHDX 드라이브 이동", ID_TL_MOVE, true);
    let tl_btn_clone = make_btn("배포판 복제", ID_TL_CLONE, false);

    let tl_hdr2 = make_lbl("[2] 배포판 내부 /etc/wsl.conf 편집 (systemd, automount, 기본 사용자)", true);
    let tl_btn_conf_load = make_btn("불러오기", ID_TL_CONF_LOAD, false);
    let tl_btn_conf_systemd = make_btn("systemd=true 1클릭 활성화", ID_TL_CONF_SYSTEMD, true);
    let tl_btn_conf_save = make_btn("저장", ID_TL_CONF_SAVE, false);
    s.tl_txt_conf = make_edit(ID_TL_CONF_EDIT, true, true);

    let tl_hdr3 = make_lbl("[3] 빠른 리눅스 명령 실행기 · USB(usbipd) 조회", true);
    let tl_btn_df = make_btn("df -h", ID_TL_PRESET_DF, false);
    let tl_btn_free = make_btn("free -h", ID_TL_PRESET_FREE, false);
    let tl_btn_ports = make_btn("열린 포트", ID_TL_PRESET_PORTS, false);
    let tl_btn_apt = make_btn("apt update", ID_TL_PRESET_APT, false);
    let tl_btn_usb = make_btn("USB 목록", ID_TL_PRESET_USB, false);
    s.tl_txt_cmd = make_edit(ID_TL_CMD_INPUT, false, true);
    SetWindowTextW(s.tl_txt_cmd, to_wide("uname -a && df -h /").as_ptr());
    s.tl_chk_root = make_chk("root 실행", ID_TL_CMD_ROOT);
    let tl_btn_run = make_btn("명령 실행", ID_TL_CMD_RUN, true);
    s.tl_txt_output = make_edit(ID_TL_OUTPUT, true, true);

    s.page_controls[7].extend([
        tl_hdr1, tl_lbl_d, s.tl_cmb_distro, tl_btn_passwd, tl_btn_status, tl_btn_update, tl_btn_ver2,
        tl_lbl_name, s.tl_txt_new_name, tl_lbl_dir, s.tl_txt_target_dir, tl_btn_browse, tl_btn_move, tl_btn_clone,
        tl_hdr2, tl_btn_conf_load, tl_btn_conf_systemd, tl_btn_conf_save, s.tl_txt_conf,
        tl_hdr3, tl_btn_df, tl_btn_free, tl_btn_ports, tl_btn_apt, s.tl_txt_cmd, s.tl_chk_root, tl_btn_run, s.tl_txt_output,
        tl_btn_usb,
    ]);

    // === PAGE 8: Listening Ports & Systemd Services ===
    let ps_lbl_d = make_lbl("대상 배포판:", false);
    s.ps_cmb_distro = make_combo(ID_PS_DISTRO);
    let ps_btn_refresh = make_btn("전체 새로고침", ID_PS_REFRESH, true);

    s.ps_lbl_port_summary = make_lbl("[1] 열린 TCP 포트 & 점유 프로세스 (더블클릭: 브라우저 열기)", true);
    let ps_btn_term = make_btn("정상 종료 (TERM)", ID_PS_KILL_TERM, false);
    let ps_btn_kill = make_btn("강제 종료 (KILL -9)", ID_PS_KILL_FORCE, true);
    let ps_btn_browser = make_btn("localhost 열기", ID_PS_OPEN_BROWSER, false);
    s.ps_port_list = make_listview(ID_PS_PORT_LIST, false);
    lv_add_col(s.ps_port_list, 0, "프로토콜", 64);
    lv_add_col(s.ps_port_list, 1, "포트", 72);
    lv_add_col(s.ps_port_list, 2, "바인드 주소", 130);
    lv_add_col(s.ps_port_list, 3, "프로세스", 150);
    lv_add_col(s.ps_port_list, 4, "PID", 76);
    lv_add_col(s.ps_port_list, 5, "소켓 상세", 320);

    s.ps_lbl_svc_summary = make_lbl("[2] WSL 내부 systemd 서비스 관리자 (더블클릭: 실시간 로그)", true);
    s.ps_chk_important = make_chk("주요/실행 중만 보기", ID_PS_CHK_IMPORTANT);
    SendMessageW(s.ps_chk_important, BM_SETCHECK, 1, 0);
    let ps_btn_s_start = make_btn("시작", ID_PS_SVC_START, false);
    let ps_btn_s_stop = make_btn("중지", ID_PS_SVC_STOP, false);
    let ps_btn_s_restart = make_btn("재시작", ID_PS_SVC_RESTART, false);
    let ps_btn_s_en = make_btn("자동시작 ON", ID_PS_SVC_ENABLE, false);
    let ps_btn_s_dis = make_btn("자동시작 OFF", ID_PS_SVC_DISABLE, false);
    let ps_btn_s_logs = make_btn("로그 보기", ID_PS_SVC_LOGS, false);
    let ps_btn_s_boot = make_btn("systemd 활성화", ID_PS_SVC_ENABLE_SYSTEMD, false);
    s.ps_svc_list = make_listview(ID_PS_SVC_LIST, false);
    lv_add_col(s.ps_svc_list, 0, "서비스 유닛", 210);
    lv_add_col(s.ps_svc_list, 1, "활성", 82);
    lv_add_col(s.ps_svc_list, 2, "세부", 88);
    lv_add_col(s.ps_svc_list, 3, "로드", 72);
    lv_add_col(s.ps_svc_list, 4, "설명", 360);

    s.page_controls[8].extend([
        ps_lbl_d, s.ps_cmb_distro, ps_btn_refresh,
        s.ps_lbl_port_summary, ps_btn_term, ps_btn_kill, ps_btn_browser, s.ps_port_list,
        s.ps_lbl_svc_summary, s.ps_chk_important,
        ps_btn_s_start, ps_btn_s_stop, ps_btn_s_restart, ps_btn_s_en, ps_btn_s_dis, ps_btn_s_logs, ps_btn_s_boot,
        s.ps_svc_list,
    ]);

    // === PAGE 9: One-Click Dev / Server Stack Provisioning ===
    let pv_lbl_d = make_lbl("대상 배포판:", false);
    s.pv_cmb_distro = make_combo(ID_PV_DISTRO);
    let pv_btn_check = make_btn("설치 상태 점검", ID_PV_CHECK, false);
    let pv_btn_install = make_btn("선택 항목 원클릭 설치 (터미널)", ID_PV_INSTALL, true);

    let pv_btn_all = make_btn("전체 선택", ID_PV_SEL_ALL, false);
    let pv_btn_none = make_btn("전체 해제", ID_PV_SEL_NONE, false);
    let pv_btn_srv = make_btn("서버 추천 프리셋", ID_PV_PRESET_SERVER, false);
    let pv_btn_dev = make_btn("개발 머신 프리셋", ID_PV_PRESET_DEV, false);
    s.pv_lbl_summary = make_lbl("새 PC에서 필요한 스택을 체크한 뒤 [선택 항목 원클릭 설치]를 누르세요.", false);

    s.pv_list = make_listview(ID_PV_LIST, true);
    lv_add_col(s.pv_list, 0, "스택 항목", 215);
    lv_add_col(s.pv_list, 1, "분류", 78);
    lv_add_col(s.pv_list, 2, "현재 상태", 160);
    lv_add_col(s.pv_list, 3, "포함 패키지 및 구성 설명", 420);

    s.page_controls[9].extend([
        pv_lbl_d, s.pv_cmb_distro, pv_btn_check, pv_btn_install,
        pv_btn_all, pv_btn_none, pv_btn_srv, pv_btn_dev, s.pv_lbl_summary,
        s.pv_list,
    ]);

    // === PAGE 10: Multi-PC Cluster Management ===
    let cl_hdr1 = make_lbl("[1] 내 PC 원격 관리 에이전트 (다른 PC의 WSL Manager에서 이 PC 제어 허용)", true);
    let cl_lbl_p = make_lbl("포트:", false);
    s.cl_txt_port = make_edit(ID_CL_PORT, false, true);
    SetWindowTextW(s.cl_txt_port, to_wide(&s.settings.current().cluster_agent_port.to_string()).as_ptr());
    s.cl_chk_autostart = make_chk("부팅 시 에이전트 자동 시작", ID_CL_AUTOSTART);
    SendMessageW(s.cl_chk_autostart, BM_SETCHECK, if s.settings.current().cluster_agent_enabled { 1 } else { 0 }, 0);
    let cl_btn_start = make_btn("에이전트 시작 (방화벽)", ID_CL_START_AGENT, true);
    let cl_btn_stop = make_btn("에이전트 중지", ID_CL_STOP_AGENT, false);
    let cl_btn_regen = make_btn("토큰 재발급", ID_CL_REGEN_TOKEN, false);

    s.cl_lbl_agent_status = make_lbl("에이전트 상태 확인 중...", false);
    let cl_btn_copy_lan = make_btn("LAN 코드", ID_CL_COPY_LAN, false);
    let cl_btn_copy_ts = make_btn("TS 코드", ID_CL_COPY_TS, false);
    let cl_btn_open_web = make_btn("웹 대시보드", ID_CL_OPEN_WEB, true);
    let cl_btn_copy_web = make_btn("웹 링크", ID_CL_COPY_WEB_URL, false);
    let cl_btn_qr = make_btn("QR 코드", ID_CL_QR_CODE, true);
    let cl_btn_tailremote = make_btn("TailRemote", ID_CL_TAILREMOTE, false);

    let cl_hdr2 = make_lbl("[2] 등록된 Windows PC 클러스터 목록 (더블클릭: 원격 상세/Docker 불러오기)", true);
    let cl_btn_add_clip = make_btn("+ 클립보드 연결 코드로 PC 추가", ID_CL_ADD_CLIP, true);
    let cl_btn_discover = make_btn("LAN 자동 검색", ID_CL_DISCOVER, false);
    let cl_btn_refresh = make_btn("전체 새로고침", ID_CL_REFRESH_ALL, false);
    let cl_btn_del = make_btn("선택 삭제", ID_CL_DEL_NODE, false);
    let cl_btn_bcache = make_btn("전체 PC 캐시정리", ID_CL_BCAST_CACHE, false);
    let cl_btn_bshut = make_btn("전체 PC WSL종료", ID_CL_BCAST_SHUTDOWN, false);

    s.cl_node_list = make_listview(ID_CL_NODE_LIST, false);
    lv_add_col(s.cl_node_list, 0, "상태", 76);
    lv_add_col(s.cl_node_list, 1, "PC 이름", 130);
    lv_add_col(s.cl_node_list, 2, "주소 (IP:포트)", 150);
    lv_add_col(s.cl_node_list, 3, "CPU", 58);
    lv_add_col(s.cl_node_list, 4, "RAM", 122);
    lv_add_col(s.cl_node_list, 5, "디스크 (WSL/여유)", 128);
    lv_add_col(s.cl_node_list, 6, "WSL 배포판", 135);
    lv_add_col(s.cl_node_list, 7, "Docker", 66);

    let cl_hdr3 = make_lbl("[3] 선택한 원격 PC 제어 (WSL · Docker · SSH/SFTP · 원격 명령/일괄 실행)", true);
    s.cl_cmb_distro = make_combo(ID_CL_DISTRO);
    let cl_btn_wstart = make_btn("WSL 시작", ID_CL_WSL_START, false);
    let cl_btn_wstop = make_btn("WSL 종료", ID_CL_WSL_STOP, false);
    let cl_btn_wcache = make_btn("캐시정리", ID_CL_WSL_CACHE, false);
    let cl_btn_wshut = make_btn("전체종료", ID_CL_WSL_SHUTDOWN, false);
    let cl_btn_ssh = make_btn("SSH 접속", ID_CL_OPEN_SSH, true);
    let cl_btn_sftp = make_btn("SFTP", ID_CL_OPEN_SFTP, false);

    let cl_btn_dk_ref = make_btn("원격 Docker 조회", ID_CL_DK_REFRESH, false);
    let cl_btn_dk_st = make_btn("시작", ID_CL_DK_START, false);
    let cl_btn_dk_sp = make_btn("중지", ID_CL_DK_STOP, false);
    let cl_btn_dk_rs = make_btn("재시작", ID_CL_DK_RESTART, false);

    s.cl_dk_list = make_listview(ID_CL_DK_LIST, false);
    lv_add_col(s.cl_dk_list, 0, "상태", 68);
    lv_add_col(s.cl_dk_list, 1, "컨테이너", 140);
    lv_add_col(s.cl_dk_list, 2, "포트", 110);
    lv_add_col(s.cl_dk_list, 3, "이미지", 120);

    s.cl_txt_cmd = make_edit(ID_CL_CMD_INPUT, false, true);
    SetWindowTextW(s.cl_txt_cmd, to_wide("hostname && uptime && df -h /").as_ptr());
    let cl_btn_run_one = make_btn("선택 실행", ID_CL_CMD_RUN_ONE, false);
    let cl_btn_run_all = make_btn("전체 PC 동시실행", ID_CL_CMD_RUN_ALL, true);
    s.cl_txt_output = make_edit(ID_CL_OUTPUT, true, true);
    let cl_btn_wol = make_btn("WoL 켜기", ID_CL_WOL, false);
    let cl_btn_lock = make_btn("PC 잠금", ID_CL_LOCK_PC, false);

    s.page_controls[10].extend([
        cl_hdr1, cl_lbl_p, s.cl_txt_port, s.cl_chk_autostart, cl_btn_start, cl_btn_stop, cl_btn_regen,
        s.cl_lbl_agent_status, cl_btn_copy_lan, cl_btn_copy_ts, cl_btn_open_web, cl_btn_copy_web, cl_btn_qr, cl_btn_tailremote,
        cl_hdr2, cl_btn_add_clip, cl_btn_discover, cl_btn_refresh, cl_btn_del, cl_btn_bcache, cl_btn_bshut,
        s.cl_node_list,
        cl_hdr3, s.cl_cmb_distro, cl_btn_wstart, cl_btn_wstop, cl_btn_wcache, cl_btn_wshut, cl_btn_ssh, cl_btn_sftp,
        cl_btn_dk_ref, cl_btn_dk_st, cl_btn_dk_sp, cl_btn_dk_rs,
        s.cl_dk_list, s.cl_txt_cmd, cl_btn_run_one, cl_btn_run_all, s.cl_txt_output,
        cl_btn_wol, cl_btn_lock,
    ]);
}

unsafe fn layout_controls(s: &AppState) {
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(s.hwnd, &mut rc);
    let w = (rc.right - rc.left).max(860);
    let h = (rc.bottom - rc.top).max(580);

    // Sidebar nav buttons (Visual order: Dashboard, Multi-PC, SSH/SFTP, Ports/Systemd, Docker, Network, Provision, WSL Tools, .wslconfig, Backup, [bottom] Settings)
    let top_order = [0usize, 10, 6, 8, 5, 1, 9, 7, 2, 3];
    for (pos, &idx) in top_order.iter().enumerate() {
        let y = 52 + (pos as i32) * 32;
        MoveWindow(s.nav_buttons[idx], 14, y, SIDEBAR_W - 28, 27, 1);
    }
    MoveWindow(s.nav_buttons[4], 14, h - STATUSBAR_H - 42, SIDEBAR_W - 28, 29, 1);

    let cx = SIDEBAR_W + 20;
    let cw = w - SIDEBAR_W - 40;
    let ch = h - STATUSBAR_H - 20;

    // === Layout Page 0: Dashboard ===
    MoveWindow(s.dash_btn_shutdown, cx + cw - 118, 16, 118, 30, 1);
    MoveWindow(s.dash_btn_dropall, cx + cw - 252, 16, 126, 30, 1);
    MoveWindow(s.dash_btn_refresh, cx + cw - 344, 16, 84, 30, 1);

    // KPI cards occupy y=58..112, Charts occupy y=124..304 (painted in WM_PAINT)
    let btn_y1 = 312;
    let btn_y2 = 345;
    let table_top = 381;
    MoveWindow(s.dash_btn_add, cx + cw - 115, btn_y1, 115, 28, 1);
    MoveWindow(s.dash_btn_term, cx, btn_y1, 74, 28, 1);
    MoveWindow(s.dash_btn_start, cx + 80, btn_y1, 62, 28, 1);
    MoveWindow(s.dash_btn_drop, cx + 148, btn_y1, 80, 28, 1);
    MoveWindow(s.dash_btn_terminate, cx + 234, btn_y1, 62, 28, 1);
    MoveWindow(s.dash_btn_delete, cx + 302, btn_y1, 62, 28, 1);

    MoveWindow(s.dash_btn_explorer, cx, btn_y2, 74, 28, 1);
    MoveWindow(s.dash_btn_vscode, cx + 80, btn_y2, 76, 28, 1);
    MoveWindow(s.dash_btn_copyip, cx + 162, btn_y2, 74, 28, 1);
    MoveWindow(s.dash_btn_setdefault, cx + 242, btn_y2, 80, 28, 1);
    MoveWindow(s.dash_btn_compact, cx + cw - 175, btn_y2, 175, 28, 1);

    let list_h = (ch - table_top).max(120);
    MoveWindow(s.dash_list, cx, table_top, cw, list_h, 1);

    // === Layout Page 1: Port Forward ===
    let p1 = &s.page_controls[1];
    MoveWindow(p1[0], cx, 50, cw - 150, 20, 1);
    MoveWindow(p1[1], cx, 74, cw - 160, 24, 1);
    MoveWindow(p1[2], cx + cw - 140, 70, 140, 28, 1);

    MoveWindow(p1[3], cx, 114, cw, 20, 1);
    MoveWindow(p1[4], cx, 138, 220, 24, 1);
    MoveWindow(p1[5], cx + 228, 136, 165, 200, 1);
    MoveWindow(p1[6], cx + 402, 135, 165, 28, 1);
    MoveWindow(p1[7], cx + 574, 135, 115, 28, 1);
    MoveWindow(p1[8], cx, 168, cw, 20, 1);

    MoveWindow(p1[9], cx, 200, cw - 230, 20, 1);
    MoveWindow(p1[19], cx + cw - 225, 196, 225, 28, 1);

    // Inline add form
    MoveWindow(p1[10], cx, 230, 62, 140, 1); // proto
    MoveWindow(p1[11], cx + 68, 230, 95, 25, 1); // laddr
    MoveWindow(p1[12], cx + 169, 230, 68, 25, 1); // lport
    MoveWindow(p1[13], cx + 243, 230, 68, 25, 1); // cport
    MoveWindow(p1[14], cx + 317, 230, 145, 180, 1); // distro
    MoveWindow(p1[15], cx + 468, 231, 95, 24, 1); // autoip
    MoveWindow(p1[16], cx + 566, 231, 95, 24, 1); // fw
    MoveWindow(p1[17], cx + cw - 172, 229, 82, 27, 1); // add
    MoveWindow(p1[18], cx + cw - 84, 229, 84, 27, 1); // del

    let rules_h = ((ch - 310) / 2).max(120);
    MoveWindow(p1[20], cx, 264, cw, rules_h, 1);

    let act_top = 274 + rules_h;
    MoveWindow(p1[21], cx, act_top, cw - 130, 20, 1);
    MoveWindow(p1[22], cx + cw - 120, act_top - 4, 120, 26, 1);
    MoveWindow(p1[23], cx, act_top + 28, cw, (ch - (act_top + 28)).max(90), 1);

    // === Layout Page 2: .wslconfig ===
    let p2 = &s.page_controls[2];
    let left_w = (cw - 20) / 2;
    let right_x = cx + left_w + 20;
    let right_w = cw - left_w - 20;
    MoveWindow(p2[0], cx, 46, cw, 20, 1);

    MoveWindow(p2[1], cx, 82, left_w, 20, 1);
    MoveWindow(p2[2], cx, 104, left_w, 26, 1);
    MoveWindow(p2[3], cx, 144, left_w, 20, 1);
    MoveWindow(p2[4], cx, 166, left_w, 26, 1);
    MoveWindow(p2[5], cx, 206, left_w, 20, 1);
    MoveWindow(p2[6], cx, 228, left_w, 26, 1);
    MoveWindow(p2[7], cx, 268, left_w, 20, 1);
    MoveWindow(p2[8], cx, 290, left_w, 180, 1);
    MoveWindow(p2[9], cx, 330, left_w, 20, 1);
    MoveWindow(p2[10], cx, 352, left_w, 160, 1);

    MoveWindow(p2[11], right_x, 82, right_w, 20, 1);
    MoveWindow(p2[12], right_x, 104, right_w, (ch - 156).max(200), 1);

    let cfg_btn_y = ch - 36;
    MoveWindow(p2[13], cx + cw - 420, cfg_btn_y, 110, 30, 1);
    MoveWindow(p2[14], cx + cw - 302, cfg_btn_y, 76, 30, 1);
    MoveWindow(p2[15], cx + cw - 218, cfg_btn_y, 218, 30, 1);

    // === Layout Page 3: Backup & Restore ===
    let p3 = &s.page_controls[3];
    let half_w = (cw - 20) / 2;
    let rx = cx + half_w + 20;

    MoveWindow(p3[0], cx, 54, half_w, 22, 1);
    MoveWindow(p3[1], cx, 84, half_w, 20, 1);
    MoveWindow(p3[2], cx, 106, half_w, 200, 1);
    MoveWindow(p3[3], cx, 144, half_w, 20, 1);
    MoveWindow(p3[4], cx, 166, half_w - 92, 26, 1);
    MoveWindow(p3[5], cx + half_w - 84, 166, 84, 26, 1);
    MoveWindow(p3[6], cx + half_w - 160, 206, 160, 30, 1);

    MoveWindow(p3[7], rx, 54, half_w, 22, 1);
    MoveWindow(p3[8], rx, 84, half_w, 20, 1);
    MoveWindow(p3[9], rx, 106, half_w, 26, 1);
    MoveWindow(p3[10], rx, 144, half_w, 20, 1);
    MoveWindow(p3[11], rx, 166, half_w - 92, 26, 1);
    MoveWindow(p3[12], rx + half_w - 84, 166, 84, 26, 1);
    MoveWindow(p3[13], rx, 204, half_w, 20, 1);
    MoveWindow(p3[14], rx, 226, half_w - 92, 26, 1);
    MoveWindow(p3[15], rx + half_w - 84, 226, 84, 26, 1);
    MoveWindow(p3[16], rx + half_w - 160, 266, 160, 30, 1);

    MoveWindow(p3[17], cx, 316, cw, 20, 1);
    MoveWindow(p3[18], cx, 340, cw, (ch - 344).max(120), 1);

    // === Layout Page 4: Settings & Automation ===
    let p4 = &s.page_controls[4];
    MoveWindow(p4[0], cx, 46, cw - 360, 20, 1);
    MoveWindow(p4[22], cx + cw - 266, 16, 148, 30, 1); // Hide to tray now
    MoveWindow(p4[11], cx + cw - 110, 16, 110, 30, 1); // Save settings
    MoveWindow(p4[14], cx + cw - 220, 46, 56, 20, 1); // theme label
    MoveWindow(p4[15], cx + cw - 160, 42, 160, 160, 1); // theme combo

    // Startup & System Tray section
    MoveWindow(p4[16], cx, 72, cw, 20, 1); // header
    MoveWindow(p4[1], cx, 94, 330, 22, 1); // run_at_startup
    MoveWindow(p4[17], cx + 340, 94, cw - 340, 22, 1); // start_minimized_on_boot
    MoveWindow(p4[18], cx + 16, 118, cw - 16, 18, 1); // registry status text
    MoveWindow(p4[19], cx, 139, 305, 22, 1); // close_to_tray
    MoveWindow(p4[20], cx + 312, 139, 250, 22, 1); // min_to_tray
    MoveWindow(p4[21], cx + 568, 139, (cw - 568).max(160), 22, 1); // tray_notify

    // Auto-start distros section
    MoveWindow(p4[2], cx, 169, cw - 160, 20, 1);
    MoveWindow(p4[3], cx + cw - 150, 165, 150, 26, 1);
    MoveWindow(p4[4], cx, 195, cw, 78, 1);

    // Auto cache cleanup section (compact 1-row)
    MoveWindow(p4[5], cx, 281, cw, 20, 1);
    MoveWindow(p4[6], cx, 303, 185, 24, 1);
    MoveWindow(p4[7], cx + 194, 306, 108, 20, 1);
    MoveWindow(p4[8], cx + 304, 303, 52, 24, 1);
    MoveWindow(p4[9], cx + 372, 306, 98, 20, 1);
    MoveWindow(p4[10], cx + 472, 303, 52, 24, 1);

    // Server Ops, Alerts (Discord/Telegram Webhook) & Scheduled Auto-Backup
    MoveWindow(p4[23], cx, 336, cw, 20, 1); // ops header
    MoveWindow(p4[24], cx, 359, 204, 24, 1); // keep awake
    MoveWindow(p4[25], cx + 210, 362, 118, 20, 1); // low disk lbl
    MoveWindow(p4[26], cx + 330, 359, 44, 24, 1); // low disk edit
    MoveWindow(p4[27], cx + 382, 362, 42, 20, 1); // webhook lbl
    MoveWindow(p4[28], cx + 426, 359, (cw - 520).max(90), 24, 1); // webhook edit
    MoveWindow(p4[29], cx + cw - 88, 358, 88, 26, 1); // webhook test btn

    MoveWindow(p4[30], cx, 389, 112, 24, 1); // autobackup chk
    MoveWindow(p4[31], cx + 116, 392, 70, 20, 1); // hours lbl
    MoveWindow(p4[32], cx + 188, 389, 40, 24, 1); // hours edit
    MoveWindow(p4[33], cx + 236, 392, 38, 20, 1); // keep lbl
    MoveWindow(p4[34], cx + 276, 389, 36, 24, 1); // keep edit
    MoveWindow(p4[35], cx + 320, 389, (cw - 398).max(80), 24, 1); // dir edit
    MoveWindow(p4[36], cx + cw - 72, 388, 72, 26, 1); // dir browse btn

    // Automation logs
    MoveWindow(p4[12], cx, 422, cw, 20, 1);
    MoveWindow(p4[13], cx, 444, cw, (ch - 448).max(80), 1);

    // === Layout Page 5: Docker Services ===
    let p5 = &s.page_controls[5];
    MoveWindow(p5[0], cx, 54, 76, 22, 1); // distro lbl
    MoveWindow(p5[1], cx + 80, 50, 170, 200, 1); // distro combo
    MoveWindow(p5[2], cx + 260, 52, 185, 24, 1); // only running chk
    MoveWindow(p5[3], cx + cw - 84, 48, 84, 28, 1); // refresh
    MoveWindow(p5[4], cx + 452, 54, (cw - 544).max(120), 22, 1); // summary

    let act_y1 = 86;
    MoveWindow(p5[5], cx, act_y1, 60, 28, 1); // start
    MoveWindow(p5[6], cx + 66, act_y1, 60, 28, 1); // stop
    MoveWindow(p5[7], cx + 132, act_y1, 66, 28, 1); // restart
    MoveWindow(p5[8], cx + 204, act_y1, 78, 28, 1); // logs
    MoveWindow(p5[9], cx + 288, act_y1, 72, 28, 1); // shell
    MoveWindow(p5[10], cx + 366, act_y1, 102, 28, 1); // browser
    MoveWindow(p5[11], cx + cw - 66, act_y1, 66, 28, 1); // remove

    let act_y2 = 120;
    MoveWindow(p5[13], cx, act_y2, 112, 28, 1); // stack start
    MoveWindow(p5[14], cx + 118, act_y2, 112, 28, 1); // stack stop
    MoveWindow(p5[15], cx + 238, act_y2, 140, 28, 1); // stats
    MoveWindow(p5[16], cx + cw - 172, act_y2, 172, 28, 1); // prune

    MoveWindow(p5[12], cx, 156, cw, (ch - 160).max(160), 1);

    // === Layout Page 6: Remote Access (SSH / SFTP Host & Client) ===
    let p6 = &s.page_controls[6];
    MoveWindow(p6[0], cx, 48, cw, 20, 1); // hdr1
    MoveWindow(p6[1], cx, 75, 50, 22, 1); // distro lbl
    MoveWindow(p6[2], cx + 52, 72, 145, 200, 1); // distro combo
    MoveWindow(p6[3], cx + 205, 75, 36, 22, 1); // port lbl
    MoveWindow(p6[4], cx + 242, 72, 62, 25, 1); // port edit
    MoveWindow(p6[5], cx + 312, 73, 148, 24, 1); // allow pw chk
    MoveWindow(p6[6], cx + cw - 364, 71, 78, 28, 1); // refresh
    MoveWindow(p6[7], cx + cw - 280, 71, 186, 28, 1); // setup wsl ssh
    MoveWindow(p6[8], cx + cw - 88, 71, 88, 28, 1); // stop

    MoveWindow(p6[9], cx, 106, cw, 20, 1); // status summary
    MoveWindow(p6[10], cx, 130, (cw - 392).max(200), 26, 1); // cmd view edit
    MoveWindow(p6[11], cx + cw - 384, 129, 76, 28, 1); // copy ssh
    MoveWindow(p6[12], cx + cw - 302, 129, 80, 28, 1); // copy sftp
    MoveWindow(p6[13], cx + cw - 216, 129, 108, 28, 1); // add key file
    MoveWindow(p6[14], cx + cw - 102, 129, 102, 28, 1); // add key clip

    MoveWindow(p6[15], cx, 166, (cw - 360).max(200), 22, 1); // win sshd status
    MoveWindow(p6[16], cx + cw - 352, 162, 146, 28, 1); // win enable
    MoveWindow(p6[17], cx + cw - 200, 162, 98, 28, 1); // win disable
    MoveWindow(p6[18], cx + cw - 96, 162, 96, 28, 1); // win copy

    // Tailscale row
    MoveWindow(p6[19], cx, 200, (cw - 360).max(200), 22, 1); // tailscale status
    MoveWindow(p6[20], cx + cw - 352, 196, 146, 28, 1); // tailscale setup/login
    MoveWindow(p6[21], cx + cw - 200, 196, 98, 28, 1); // ts ssh copy
    MoveWindow(p6[22], cx + cw - 96, 196, 96, 28, 1); // ts sftp copy

    MoveWindow(p6[23], cx, 236, cw, 20, 1); // hdr2
    // Inline add form
    MoveWindow(p6[24], cx, 260, 110, 25, 1); // name
    MoveWindow(p6[25], cx + 116, 260, 140, 25, 1); // host
    MoveWindow(p6[26], cx + 262, 260, 52, 25, 1); // port
    MoveWindow(p6[27], cx + 320, 260, 86, 25, 1); // user
    MoveWindow(p6[28], cx + 412, 260, (cw - 636).max(80), 25, 1); // key path
    MoveWindow(p6[29], cx + cw - 218, 259, 46, 27, 1); // browse key
    MoveWindow(p6[30], cx + cw - 166, 259, 64, 27, 1); // add
    MoveWindow(p6[31], cx + cw - 96, 259, 96, 27, 1); // import ssh config

    // Client action bar
    MoveWindow(p6[32], cx, 294, 120, 28, 1); // open ssh
    MoveWindow(p6[33], cx + 126, 294, 86, 28, 1); // open sftp
    MoveWindow(p6[34], cx + 218, 294, 120, 28, 1); // upload scp
    MoveWindow(p6[35], cx + 344, 294, 130, 28, 1); // download scp
    MoveWindow(p6[36], cx + cw - 84, 294, 84, 28, 1); // del

    MoveWindow(p6[37], cx, 328, cw, (ch - 332).max(120), 1); // client listview

    // === Layout Page 7: WSL Power Tools ===
    let p7 = &s.page_controls[7];
    let tl_lw = (cw - 16) / 2;
    let tl_rx = cx + tl_lw + 16;
    let tl_rw = cw - tl_lw - 16;

    MoveWindow(p7[0], cx, 48, cw, 20, 1); // hdr1
    MoveWindow(p7[1], cx, 75, 76, 22, 1); // distro lbl
    MoveWindow(p7[2], cx + 80, 72, 165, 200, 1); // distro combo
    MoveWindow(p7[3], cx + 252, 71, 102, 28, 1); // passwd
    MoveWindow(p7[4], cx + 360, 71, 102, 28, 1); // wsl status
    MoveWindow(p7[5], cx + 468, 71, 102, 28, 1); // wsl update
    MoveWindow(p7[6], cx + 576, 71, 114, 28, 1); // set wsl2

    // Left: Move / Clone
    MoveWindow(p7[7], cx, 114, tl_lw, 20, 1); // new name lbl
    MoveWindow(p7[8], cx, 136, tl_lw, 25, 1); // new name edit
    MoveWindow(p7[9], cx, 170, tl_lw, 20, 1); // target dir lbl
    MoveWindow(p7[10], cx, 192, tl_lw - 74, 25, 1); // target dir edit
    MoveWindow(p7[11], cx + tl_lw - 68, 191, 68, 27, 1); // browse
    MoveWindow(p7[12], cx, 228, (tl_lw - 8) / 2, 30, 1); // move vhdx
    MoveWindow(p7[13], cx + (tl_lw - 8) / 2 + 8, 228, tl_lw - (tl_lw - 8) / 2 - 8, 30, 1); // clone

    // Right: /etc/wsl.conf editor
    MoveWindow(p7[14], tl_rx, 114, tl_rw, 20, 1); // hdr2
    MoveWindow(p7[15], tl_rx, 138, 76, 26, 1); // load
    MoveWindow(p7[16], tl_rx + 82, 138, 176, 26, 1); // systemd 1-click
    MoveWindow(p7[17], tl_rx + tl_rw - 68, 138, 68, 26, 1); // save
    MoveWindow(p7[18], tl_rx, 170, tl_rw, 92, 1); // conf edit

    // Bottom: Quick Command Runner
    MoveWindow(p7[19], cx, 274, cw - 406, 20, 1); // hdr3
    MoveWindow(p7[20], cx + cw - 398, 270, 58, 26, 1); // df -h
    MoveWindow(p7[21], cx + cw - 334, 270, 64, 26, 1); // free -h
    MoveWindow(p7[22], cx + cw - 264, 270, 76, 26, 1); // ports
    MoveWindow(p7[23], cx + cw - 182, 270, 86, 26, 1); // apt update
    MoveWindow(p7[28], cx + cw - 90, 270, 90, 26, 1); // USB list (usbipd)

    MoveWindow(p7[24], cx, 304, cw - 180, 26, 1); // cmd input
    MoveWindow(p7[25], cx + cw - 172, 305, 80, 24, 1); // root chk
    MoveWindow(p7[26], cx + cw - 86, 303, 86, 28, 1); // run
    MoveWindow(p7[27], cx, 338, cw, (ch - 342).max(140), 1); // output edit

    // === Layout Page 8: Listening Ports & Systemd Services ===
    let p8 = &s.page_controls[8];
    MoveWindow(p8[0], cx, 52, 76, 22, 1); // distro lbl
    MoveWindow(p8[1], cx + 80, 48, 175, 200, 1); // distro combo
    MoveWindow(p8[2], cx + cw - 110, 46, 110, 28, 1); // refresh all

    MoveWindow(p8[3], cx, 86, cw - 360, 20, 1); // port summary
    MoveWindow(p8[4], cx + cw - 352, 82, 118, 26, 1); // kill term
    MoveWindow(p8[5], cx + cw - 228, 82, 122, 26, 1); // kill force
    MoveWindow(p8[6], cx + cw - 100, 82, 100, 26, 1); // open browser

    let port_list_h = ((ch - 180) * 44 / 100).max(130);
    MoveWindow(p8[7], cx, 114, cw, port_list_h, 1); // port listview

    let svc_top = 124 + port_list_h;
    MoveWindow(p8[8], cx, svc_top, cw - 170, 20, 1); // svc summary
    MoveWindow(p8[9], cx + cw - 164, svc_top - 2, 164, 24, 1); // chk important

    let svc_btn_y = svc_top + 26;
    MoveWindow(p8[10], cx, svc_btn_y, 60, 26, 1); // start
    MoveWindow(p8[11], cx + 66, svc_btn_y, 60, 26, 1); // stop
    MoveWindow(p8[12], cx + 132, svc_btn_y, 68, 26, 1); // restart
    MoveWindow(p8[13], cx + 206, svc_btn_y, 92, 26, 1); // enable
    MoveWindow(p8[14], cx + 304, svc_btn_y, 96, 26, 1); // disable
    MoveWindow(p8[15], cx + 406, svc_btn_y, 78, 26, 1); // logs
    MoveWindow(p8[16], cx + cw - 118, svc_btn_y, 118, 26, 1); // enable systemd

    let svc_list_y = svc_btn_y + 32;
    MoveWindow(p8[17], cx, svc_list_y, cw, (ch - svc_list_y).max(130), 1); // svc listview

    // === Layout Page 9: Stack Provisioning ===
    let p9 = &s.page_controls[9];
    MoveWindow(p9[0], cx, 52, 76, 22, 1); // distro lbl
    MoveWindow(p9[1], cx + 80, 48, 175, 200, 1); // distro combo
    MoveWindow(p9[2], cx + cw - 322, 46, 112, 28, 1); // check installed
    MoveWindow(p9[3], cx + cw - 204, 46, 204, 28, 1); // install selected

    MoveWindow(p9[4], cx, 84, 78, 26, 1); // sel all
    MoveWindow(p9[5], cx + 84, 84, 78, 26, 1); // sel none
    MoveWindow(p9[6], cx + 168, 84, 116, 26, 1); // preset server
    MoveWindow(p9[7], cx + 290, 84, 122, 26, 1); // preset dev
    MoveWindow(p9[8], cx + 422, 87, (cw - 422).max(160), 20, 1); // summary

    MoveWindow(p9[9], cx, 118, cw, (ch - 122).max(200), 1); // stack checklist

    // === Layout Page 10: Multi-PC Cluster ===
    let p10 = &s.page_controls[10];
    MoveWindow(p10[0], cx, 46, cw, 20, 1); // hdr1
    MoveWindow(p10[1], cx, 73, 36, 20, 1); // port lbl
    MoveWindow(p10[2], cx + 40, 69, 68, 25, 1); // port edit
    MoveWindow(p10[3], cx + 116, 70, 185, 24, 1); // autostart chk
    MoveWindow(p10[4], cx + cw - 362, 68, 152, 27, 1); // start agent
    MoveWindow(p10[5], cx + cw - 204, 68, 102, 27, 1); // stop agent
    MoveWindow(p10[6], cx + cw - 96, 68, 96, 27, 1); // regen token

    MoveWindow(p10[7], cx, 104, (cw - 472).max(140), 20, 1); // agent status lbl
    MoveWindow(p10[8], cx + cw - 464, 100, 68, 27, 1); // copy lan code
    MoveWindow(p10[9], cx + cw - 392, 100, 62, 27, 1); // copy ts code
    MoveWindow(p10[10], cx + cw - 326, 100, 86, 27, 1); // open web dashboard
    MoveWindow(p10[11], cx + cw - 236, 100, 66, 27, 1); // copy web url
    MoveWindow(p10[12], cx + cw - 166, 100, 74, 27, 1); // QR code popup
    MoveWindow(p10[13], cx + cw - 88, 100, 88, 27, 1); // TailRemote hybrid

    MoveWindow(p10[14], cx, 136, cw, 20, 1); // hdr2
    MoveWindow(p10[15], cx, 160, 198, 27, 1); // add clip
    MoveWindow(p10[16], cx + 204, 160, 102, 27, 1); // discover
    MoveWindow(p10[17], cx + 312, 160, 96, 27, 1); // refresh all
    MoveWindow(p10[18], cx + 414, 160, 74, 27, 1); // del
    MoveWindow(p10[19], cx + cw - 236, 160, 114, 27, 1); // bcast cache
    MoveWindow(p10[20], cx + cw - 116, 160, 116, 27, 1); // bcast shutdown

    let node_h = ((ch - 260) * 42 / 100).max(115);
    MoveWindow(p10[21], cx, 194, cw, node_h, 1); // node listview

    let sec3_y = 204 + node_h;
    MoveWindow(p10[22], cx, sec3_y, cw - 172, 20, 1); // hdr3
    MoveWindow(p10[39], cx + cw - 166, sec3_y - 3, 80, 24, 1); // WoL
    MoveWindow(p10[40], cx + cw - 82, sec3_y - 3, 82, 24, 1); // Remote PC Lock

    let act_y = sec3_y + 24;
    MoveWindow(p10[23], cx, act_y, 124, 180, 1); // distro combo
    MoveWindow(p10[24], cx + 130, act_y, 68, 26, 1); // wsl start
    MoveWindow(p10[25], cx + 202, act_y, 68, 26, 1); // wsl stop
    MoveWindow(p10[26], cx + 274, act_y, 66, 26, 1); // wsl cache
    MoveWindow(p10[27], cx + 344, act_y, 68, 26, 1); // wsl shutdown
    MoveWindow(p10[28], cx + 418, act_y, 70, 26, 1); // ssh
    MoveWindow(p10[29], cx + 492, act_y, 52, 26, 1); // sftp

    let dk_btn_x = (cx + 556).min(cx + cw - 270);
    MoveWindow(p10[30], dk_btn_x, act_y, 108, 26, 1); // dk refresh
    MoveWindow(p10[31], dk_btn_x + 112, act_y, 46, 26, 1); // dk start
    MoveWindow(p10[32], dk_btn_x + 162, act_y, 46, 26, 1); // dk stop
    MoveWindow(p10[33], dk_btn_x + 212, act_y, 56, 26, 1); // dk restart

    let bot_y = act_y + 32;
    let bot_h = (ch - bot_y).max(110);
    let cl_lw = (cw - 14) / 2;
    let cl_rx = cx + cl_lw + 14;
    let cl_rw = cw - cl_lw - 14;

    MoveWindow(p10[34], cx, bot_y, cl_lw, bot_h, 1); // remote docker listview
    MoveWindow(p10[35], cl_rx, bot_y, (cl_rw - 196).max(100), 25, 1); // cmd input
    MoveWindow(p10[36], cl_rx + cl_rw - 190, bot_y - 1, 74, 27, 1); // run one
    MoveWindow(p10[37], cl_rx + cl_rw - 112, bot_y - 1, 112, 27, 1); // run all
    MoveWindow(p10[38], cl_rx, bot_y + 30, cl_rw, (bot_h - 30).max(75), 1); // output
}

unsafe fn switch_page(s: &mut AppState, page: usize) {
    s.active_page = page;
    for (idx, controls) in s.page_controls.iter().enumerate() {
        let cmd = if idx == page { SW_SHOW } else { SW_HIDE };
        for &ctrl in controls {
            ShowWindow(ctrl, cmd);
        }
        SendMessageW(
            s.nav_buttons[idx],
            WM_SETFONT,
            (if idx == page { s.font_bold } else { s.font_normal }) as WPARAM,
            1,
        );
    }

    s.monitor.set_dashboard_active(page == 0);
    if page == 1 {
        let mirrored = s.port_forward.is_mirrored_mode();
        SendMessageW(s.pf_chk_mirrored, BM_SETCHECK, if mirrored { 1 } else { 0 }, 0);
        let cur = s.settings.current();
        SendMessageW(s.pf_chk_autosync, BM_SETCHECK, if cur.auto_port_sync_enabled { 1 } else { 0 }, 0);
        spawn_refresh_proxies(s);
    } else if page == 2 {
        load_wslconfig_into_ui(s);
    } else if page == 4 {
        load_settings_into_ui(s);
    } else if page == 5 {
        spawn_refresh_docker(s);
    } else if page == 6 {
        refresh_ssh_profiles_listview(s);
        spawn_refresh_remote_status(s);
    } else if page == 7 {
        spawn_load_wsl_conf(s);
    } else if page == 8 {
        spawn_refresh_ports_and_services(s);
    } else if page == 9 {
        refresh_provision_listview(s);
        spawn_check_stacks(s);
    } else if page == 10 {
        update_cluster_agent_label(s);
        refresh_cluster_nodes_listview(s);
        if !s.cluster_nodes.is_empty() {
            spawn_refresh_cluster_statuses(s);
        }
    }

    InvalidateRect(s.hwnd, null(), 1);
}

unsafe fn paint_window(s: &AppState) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(s.hwnd, &mut ps);
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(s.hwnd, &mut rc);
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;

    // Paint window background with active theme
    let content_rc = RECT { left: SIDEBAR_W, top: 0, right: w, bottom: h - STATUSBAR_H };
    FillRect(hdc, &content_rc, s.brush_bg);

    // Sidebar background + right divider
    let sidebar_rc = RECT { left: 0, top: 0, right: SIDEBAR_W, bottom: h - STATUSBAR_H };
    FillRect(hdc, &sidebar_rc, s.brush_sidebar);
    let div_rc = RECT { left: SIDEBAR_W - 1, top: 0, right: SIDEBAR_W, bottom: h - STATUSBAR_H };
    let border_br = CreateSolidBrush(s.theme.border);
    FillRect(hdc, &div_rc, border_br);

    // Sidebar app brand title
    SetBkMode(hdc, TRANSPARENT as i32);
    SelectObject(hdc, s.font_title);
    SetTextColor(hdc, s.theme.accent);
    let mut brand_rc = RECT { left: 16, top: 14, right: SIDEBAR_W - 10, bottom: 44 };
    let brand = to_wide("✦ wsl-manager");
    DrawTextW(hdc, brand.as_ptr(), (brand.len() - 1) as i32, &mut brand_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Active page header title
    let page_title = match s.active_page {
        0 => ">_ WSL2 실시간 대시보드",
        1 => ">_ 네트워크 및 포트 포워딩",
        2 => ">_ .wslconfig 전역 설정 편집기",
        3 => ">_ 배포판 백업 및 복원",
        5 => ">_ WSL 내부 Docker 서비스",
        6 => ">_ 원격 접속 (SSH · SFTP · Tailscale)",
        7 => ">_ WSL 고급 도구 (이동 · 복제 · systemd · 명령 실행)",
        8 => ">_ 열린 포트 프로세스 (Kill) & systemd 서비스 관리자",
        9 => ">_ 새 PC 원클릭 개발/서버 스택 설치 (프로비저닝)",
        10 => ">_ 멀티 PC 통합 관리 (클러스터 에이전트 & 원격 제어)",
        _ => ">_ 자동화 엔진 및 앱 설정",
    };
    SelectObject(hdc, s.font_title);
    SetTextColor(hdc, s.theme.text);
    let mut hdr_rc = RECT { left: SIDEBAR_W + 20, top: 14, right: w - 360, bottom: 44 };
    let pt_w = to_wide(page_title);
    DrawTextW(hdc, pt_w.as_ptr(), (pt_w.len() - 1) as i32, &mut hdr_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Paint Dashboard KPI Cards + Real-time Charts
    if s.active_page == 0 {
        let cx = SIDEBAR_W + 20;
        let cw = (w - SIDEBAR_W - 40).max(600);
        let gap = 10;

        let w_cpu = ((cw - gap * 3) as f64 * 0.18) as i32;
        let w_ram = ((cw - gap * 3) as f64 * 0.31) as i32;
        let w_disk = ((cw - gap * 3) as f64 * 0.31) as i32;
        let w_wsl = cw - gap * 3 - w_cpu - w_ram - w_disk;

        let sample = s.monitor.latest();
        let cpu_val = format!("{:.1}%", sample.cpu_percent);
        let ram_val = format!("{:.1}%", sample.memory_usage_percent());
        let ram_sub = format!("({:.1} / {:.1} GB)", sample.memory_used_mb / 1024.0, sample.memory_limit_mb / 1024.0);
        let running = s.distros.iter().filter(|d| d.is_running()).count();
        let wsl_val = format!("{} / {} 실행 중", running, s.distros.len());

        let y_top = 56;
        let y_bot = 110;
        let x0 = cx;
        let x1 = x0 + w_cpu + gap;
        let x2 = x1 + w_ram + gap;
        let x3 = x2 + w_disk + gap;

        paint_kpi_card(hdc, RECT { left: x0, top: y_top, right: x0 + w_cpu, bottom: y_bot }, "CPU", &cpu_val, "", s.theme.cpu_line, s);
        paint_kpi_card(hdc, RECT { left: x1, top: y_top, right: x1 + w_ram, bottom: y_bot }, "RAM", &ram_val, &ram_sub, s.theme.ram_line, s);
        paint_kpi_card(hdc, RECT { left: x2, top: y_top, right: x2 + w_disk, bottom: y_bot }, "DISK", &s.total_disk_text, &s.host_free_text, s.theme.disk_val, s);
        paint_kpi_card(hdc, RECT { left: x3, top: y_top, right: x3 + w_wsl, bottom: y_bot }, "WSL", &wsl_val, "", s.theme.text, s);

        let history = s.monitor.history_snapshot();
        let cpu_vals: Vec<f64> = history.iter().map(|x| x.cpu_percent).collect();
        let ram_vals: Vec<f64> = history.iter().map(|x| x.memory_usage_percent()).collect();

        let chart_w = (cw - 12) / 2;
        let c1 = RECT { left: cx, top: 122, right: cx + chart_w, bottom: 304 };
        let c2 = RECT { left: cx + chart_w + 12, top: 122, right: cx + cw, bottom: 304 };

        let cpu_colors = ChartColors {
            card_bg: s.theme.card,
            card_border: s.theme.border,
            title_text: s.theme.text,
            axis_text: s.theme.muted,
            grid_line: s.theme.grid,
            line: s.theme.cpu_line,
            fill: s.theme.cpu_fill,
        };
        let ram_colors = ChartColors {
            card_bg: s.theme.card,
            card_border: s.theme.border,
            title_text: s.theme.text,
            axis_text: s.theme.muted,
            grid_line: s.theme.grid,
            line: s.theme.ram_line,
            fill: s.theme.ram_fill,
        };

        paint_line_chart(hdc, c1, "실시간 CPU 사용률 (60초)", &cpu_vals, cpu_colors, s.font_bold, s.font_small);
        paint_line_chart(hdc, c2, "실시간 메모리 사용률 (60초)", &ram_vals, ram_colors, s.font_bold, s.font_small);
    }

    // Bottom Status Bar
    let sb_rc = RECT { left: 0, top: h - STATUSBAR_H, right: w, bottom: h };
    FillRect(hdc, &sb_rc, s.brush_card);
    let sb_top = RECT { left: 0, top: h - STATUSBAR_H, right: w, bottom: h - STATUSBAR_H + 1 };
    FillRect(hdc, &sb_top, border_br);
    DeleteObject(border_br);

    SelectObject(hdc, s.font_small);
    SetTextColor(hdc, s.theme.text);
    let mut st_left = RECT { left: 12, top: h - STATUSBAR_H + 2, right: w - 290, bottom: h };
    let st_w = to_wide(&s.status_text);
    DrawTextW(hdc, st_w.as_ptr(), (st_w.len() - 1) as i32, &mut st_left, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SetTextColor(hdc, s.theme.muted);
    let mut st_right = RECT { left: w - 280, top: h - STATUSBAR_H + 2, right: w - 12, bottom: h };
    let pr_w = to_wide(&s.privilege_text);
    DrawTextW(hdc, pr_w.as_ptr(), (pr_w.len() - 1) as i32, &mut st_right, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    EndPaint(s.hwnd, &ps);
}

unsafe fn paint_kpi_card(
    hdc: HDC,
    rc: RECT,
    label: &str,
    value: &str,
    sub: &str,
    val_color: u32,
    s: &AppState,
) {
    let w = (rc.right - rc.left).max(1);
    let h = (rc.bottom - rc.top).max(1);
    let mem_dc = CreateCompatibleDC(hdc);
    let mem_bmp = CreateCompatibleBitmap(hdc, w, h);
    let old_bmp = SelectObject(mem_dc, mem_bmp);

    let full = RECT { left: 0, top: 0, right: w, bottom: h };
    FillRect(mem_dc, &full, s.brush_card);
    let border = CreateSolidBrush(s.theme.border);
    FrameRect(mem_dc, &full, border);
    DeleteObject(border);

    SetBkMode(mem_dc, TRANSPARENT as i32);

    // Measure label width accurately
    let old_font = SelectObject(mem_dc, s.font_bold);
    SetTextColor(mem_dc, s.theme.muted);
    let lw = to_wide(label);
    let mut lbl_sz = SIZE { cx: 0, cy: 0 };
    GetTextExtentPoint32W(mem_dc, lw.as_ptr(), (lw.len() - 1) as i32, &mut lbl_sz);
    let mut lbl_rc = RECT { left: 12, top: 0, right: 12 + lbl_sz.cx + 4, bottom: h };
    DrawTextW(mem_dc, lw.as_ptr(), (lw.len() - 1) as i32, &mut lbl_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Measure value width accurately
    let val_x = 12 + lbl_sz.cx + 10;
    SelectObject(mem_dc, s.font_kpi_val);
    SetTextColor(mem_dc, val_color);
    let vw = to_wide(value);
    let mut val_sz = SIZE { cx: 0, cy: 0 };
    GetTextExtentPoint32W(mem_dc, vw.as_ptr(), (vw.len() - 1) as i32, &mut val_sz);
    let mut val_rc = RECT { left: val_x, top: 0, right: (w - 6).max(val_x + 10), bottom: h };
    DrawTextW(mem_dc, vw.as_ptr(), (vw.len() - 1) as i32, &mut val_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Render optional subtitle right next to value with zero overlap
    if !sub.is_empty() {
        let sub_x = val_x + val_sz.cx + 8;
        if sub_x < w - 16 {
            SelectObject(mem_dc, s.font_small);
            SetTextColor(mem_dc, s.theme.muted);
            let sw = to_wide(sub);
            let mut sub_rc = RECT { left: sub_x, top: 4, right: w - 8, bottom: h };
            DrawTextW(mem_dc, sw.as_ptr(), (sw.len() - 1) as i32, &mut sub_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        }
    }

    SelectObject(mem_dc, old_font);
    BitBlt(hdc, rc.left, rc.top, w, h, mem_dc, 0, 0, SRCCOPY);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(mem_bmp);
    DeleteDC(mem_dc);
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let s = &mut *ptr;

    if msg == s.activate_msg_id && s.activate_msg_id != 0 {
        show_and_activate(s);
        return 0;
    }

    match msg {
        WM_SIZE => {
            layout_controls(s);
            InvalidateRect(hwnd, null(), 1);
            0
        }
        WM_PAINT => {
            paint_window(s);
            0
        }
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, s.theme.text);
            s.brush_bg as LRESULT
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let hdc = wparam as HDC;
            SetBkColor(hdc, s.theme.card);
            SetTextColor(hdc, s.theme.text);
            s.brush_card as LRESULT
        }
        WM_POWERBROADCAST => {
            if wparam as u32 == PBT_APMRESUMEAUTOMATIC {
                let hwnd_val = s.hwnd as usize;
                let ev_q = s.events.clone();
                let auto_svc = s.automation.clone();
                let cli = s.wsl_cli.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(4));
                    let logs = auto_svc.ensure_auto_start_distros("절전 모드 해제");
                    for l in logs {
                        push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(l));
                    }
                    let d = cli.get_distros(true);
                    push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(d));
                });
            }
            1
        }
        WM_TRAY_CALLBACK => {
            let ev = (lparam & 0xFFFF) as u32;
            if ev == WM_LBUTTONDBLCLK {
                show_and_activate(s);
            } else if ev == WM_RBUTTONUP {
                show_tray_context_menu(s);
            }
            0
        }
        WM_UI_EVENT => {
            drain_ui_events(s);
            0
        }
        WM_NOTIFY => {
            let nmhdr = &*(lparam as *const NMHDR);
            if nmhdr.hwndFrom == s.dash_list && nmhdr.code == NM_DBLCLK {
                if let Some(d) = selected_distro(s) {
                    s.wsl_cli.open_terminal(&d.name);
                    set_status(s, format!("{} 터미널을 열었습니다.", d.name));
                }
            } else if nmhdr.hwndFrom == s.dk_list && nmhdr.code == NM_DBLCLK {
                if let Some(c) = selected_docker_container(s) {
                    let distro = get_combo_selected_text(s.dk_cmb_distro);
                    s.wsl_cli.open_docker_logs(&distro, &c.runtime, c.use_root, &c.name);
                    set_status(s, format!("'{}' 컨테이너 실시간 로그를 열었습니다.", c.name));
                }
            } else if nmhdr.hwndFrom == s.rem_cli_list && nmhdr.code == NM_DBLCLK {
                if let Some(p) = selected_ssh_profile(s) {
                    open_ssh_client(&p);
                    set_status(s, format!("SSH 연결 열기: {} ({}@{}:{})", p.name, p.username, p.host, p.port));
                }
            } else if nmhdr.hwndFrom == s.ps_port_list && nmhdr.code == NM_DBLCLK {
                if let Some(port_info) = selected_listening_port(s) {
                    let url = format!("http://localhost:{}", port_info.port);
                    open_url_in_browser(&url);
                    set_status(s, format!("브라우저 열기: {}", url));
                }
            } else if nmhdr.hwndFrom == s.ps_svc_list && nmhdr.code == NM_DBLCLK {
                if let Some(svc) = selected_systemd_service(s) {
                    let distro = get_combo_selected_text(s.ps_cmb_distro);
                    open_systemd_logs(&distro, &svc.unit);
                    set_status(s, format!("'{}' 실시간 journalctl 로그를 열었습니다.", svc.unit));
                }
            } else if nmhdr.hwndFrom == s.cl_node_list && nmhdr.code == NM_DBLCLK {
                sync_selected_cluster_node_distros(s);
                spawn_fetch_selected_cluster_docker(s);
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            handle_command(s, id, code);
            0
        }
        WM_SYSCOMMAND => {
            if (wparam as u32 & 0xFFF0) == SC_MINIMIZE && s.settings.current().minimize_to_tray_on_minimize {
                hide_to_tray(s);
                return 0;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_CLOSE => {
            if !s.allow_close && s.settings.current().minimize_to_tray_on_close {
                hide_to_tray(s);
                return 0;
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn drain_ui_events(s: &mut AppState) {
    let mut pending = Vec::new();
    {
        let mut q = s.events.lock().unwrap();
        while let Some(ev) = q.pop_front() {
            pending.push(ev);
        }
    }

    let mut repaint_dashboard = false;
    for ev in pending {
        match ev {
            UiEvent::Sample(sample) => {
                repaint_dashboard = true;
                if s.last_vmmem_running != Some(sample.is_vmmem_running) {
                    s.last_vmmem_running = Some(sample.is_vmmem_running);
                    s.is_any_wsl_running = sample.is_vmmem_running || s.distros.iter().any(|d| d.is_running());
                    update_tray_icon(s);
                    spawn_refresh_distros(s);
                }
            }
            UiEvent::DistrosLoaded(distros) => {
                s.distros = distros;
                s.is_any_wsl_running = s.distros.iter().any(|d| d.is_running());
                update_disk_summary(s);
                update_tray_icon(s);
                refresh_distro_controls(s);
                let running = s.distros.iter().filter(|d| d.is_running()).count();
                s.status_text = format!("배포판 {}개 조회 완료 ({}개 실행 중)", s.distros.len(), running);
                repaint_dashboard = true;
                if s.docker_containers.is_empty() && s.is_any_wsl_running {
                    spawn_refresh_docker(s);
                }
            }
            UiEvent::Status(msg) => {
                set_status(s, msg);
            }
            UiEvent::Notify(title, body) => {
                set_status(s, body.clone());
                show_tray_notification(s, &title, &body);
            }
            UiEvent::ProxiesLoaded(proxies) => {
                s.active_proxies = proxies;
                refresh_active_proxies_listview(s);
            }
            UiEvent::ManualRulesApplied(rules, msg) => {
                s.manual_rules = rules;
                refresh_manual_rules_listview(s);
                set_status(s, msg);
                spawn_refresh_proxies(s);
            }
            UiEvent::AutoPortsUpdated(ports, msg) => {
                s.auto_synced_ports = ports;
                let text = if s.auto_synced_ports.is_empty() {
                    "현재 자동 동기화 포트: 없음".to_string()
                } else {
                    let joined: Vec<String> = s.auto_synced_ports.iter().map(|p| format!(":{}", p)).collect();
                    format!("현재 자동 동기화 포트: {}", joined.join("  "))
                };
                SetWindowTextW(s.pf_lbl_synced_ports, to_wide(&text).as_ptr());
                set_status(s, msg);
            }
            UiEvent::BackupLog(line) => {
                let entry = format!("[{}] {}", now_hms(), line);
                SendMessageW(s.bk_log_list, LB_INSERTSTRING, 0, to_wide(&entry).as_ptr() as LPARAM);
                set_status(s, line);
            }
            UiEvent::AutomationLog(line) => {
                let entry = format!("[{}] {}", now_hms(), line);
                SendMessageW(s.set_log_list, LB_INSERTSTRING, 0, to_wide(&entry).as_ptr() as LPARAM);
                set_status(s, line.clone());
                if line.contains("자동 캐시 정리") {
                    show_tray_notification(s, "WSL 자동 캐시 정리", &line);
                }
            }
            UiEvent::DockerLoaded(result) => match result {
                Ok((runtime, containers)) => {
                    s.docker_runtime = runtime;
                    s.docker_containers = containers;
                    refresh_docker_listview(s);
                    let run_cnt = s.docker_containers.iter().filter(|c| c.is_running()).count();
                    let summary = format!(
                        "{}: 실행 중 {}개 / 전체 {}개",
                        s.docker_runtime.to_ascii_uppercase(),
                        run_cnt,
                        s.docker_containers.len()
                    );
                    SetWindowTextW(s.dk_lbl_summary, to_wide(&summary).as_ptr());
                    set_status(s, summary);
                }
                Err(err) => {
                    s.docker_containers.clear();
                    refresh_docker_listview(s);
                    SetWindowTextW(s.dk_lbl_summary, to_wide(&err).as_ptr());
                    set_status(s, err);
                }
            },
            UiEvent::DockerStatsLoaded(result) => match result {
                Ok(stats_map) => {
                    for c in &mut s.docker_containers {
                        let matched = stats_map.get(&c.id).or_else(|| {
                            stats_map
                                .iter()
                                .find(|(k, _)| c.id.starts_with(k.as_str()) || k.starts_with(c.id.as_str()))
                                .map(|(_, v)| v)
                        });
                        if let Some(val) = matched {
                            c.stats_text = val.clone();
                        } else if !c.is_running() {
                            c.stats_text = "-".to_string();
                        }
                    }
                    refresh_docker_listview(s);
                    set_status(s, format!("Docker 컨테이너 {}개의 CPU/RAM 스냅샷을 갱신했습니다.", stats_map.len()));
                }
                Err(e) => {
                    set_status(s, format!("Docker stats 조회 실패: {}", e));
                }
            },
            UiEvent::RemoteStatusLoaded(st) => {
                let sshd_str = if st.wsl_sshd_running {
                    "실행 중"
                } else if st.wsl_sshd_installed {
                    "중지됨"
                } else {
                    "미설치"
                };
                let net_str = if st.is_mirrored {
                    "Mirrored"
                } else if st.windows_portproxy_ok {
                    "NAT 포워딩 완료"
                } else {
                    "NAT 포워딩 필요"
                };
                let fw_str = if st.windows_fw_open { "허용" } else { "닫힘" };
                let summary = format!(
                    "이 PC LAN IP: {}  |  WSL sshd: {} (포트 {})  |  네트워크: {}  |  방화벽: {}",
                    st.lan_ip, sshd_str, st.wsl_ssh_port, net_str, fw_str
                );
                SetWindowTextW(s.rem_lbl_status, to_wide(&summary).as_ptr());
                let cmds = format!("{}    |    {}", st.ssh_command(), st.sftp_command());
                SetWindowTextW(s.rem_txt_cmd, to_wide(&cmds).as_ptr());
                let win_txt = format!(
                    "Windows 자체 OpenSSH 서버 (포트 22): {}  |  접속: {}",
                    st.win_sshd_status,
                    st.win_ssh_command()
                );
                SetWindowTextW(s.rem_lbl_win_status, to_wide(&win_txt).as_ptr());

                let ts_txt = if !st.tailscale_installed {
                    "Tailscale (외부망 접속): 미설치 — [Tailscale 설치·로그인]으로 집/회사 밖에서도 바로 접속".to_string()
                } else if st.tailscale_connected {
                    let dns_part = if st.tailscale_dns.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", st.tailscale_dns)
                    };
                    format!(
                        "Tailscale (외부망): 연결됨 {}{}  |  {}",
                        st.tailscale_ip,
                        dns_part,
                        st.tailscale_ssh_command()
                    )
                } else {
                    "Tailscale (외부망): 설치됨 (로그아웃/중지) — [Tailscale 설치·로그인] 클릭".to_string()
                };
                SetWindowTextW(s.rem_lbl_ts_status, to_wide(&ts_txt).as_ptr());
                s.last_remote_status = Some(st);
            }
            UiEvent::WslConfLoaded(text) => {
                SetWindowTextW(s.tl_txt_conf, to_wide(&text).as_ptr());
            }
            UiEvent::ToolOutput(status, output) => {
                SetWindowTextW(s.tl_txt_output, to_wide(&output).as_ptr());
                set_status(s, status);
            }
            UiEvent::PortsLoaded(res) => match res {
                Ok(ports) => {
                    s.listening_ports = ports;
                    refresh_ports_listview(s);
                    let txt = format!(
                        "[1] 열린 TCP 포트 {}개 (더블클릭: localhost 브라우저 열기)",
                        s.listening_ports.len()
                    );
                    SetWindowTextW(s.ps_lbl_port_summary, to_wide(&txt).as_ptr());
                }
                Err(err) => {
                    s.listening_ports.clear();
                    refresh_ports_listview(s);
                    SetWindowTextW(s.ps_lbl_port_summary, to_wide(&format!("[1] {}", err)).as_ptr());
                }
            },
            UiEvent::ServicesLoaded(res) => match res {
                Ok(svcs) => {
                    let active_cnt = svcs.iter().filter(|x| x.active_state == "active").count();
                    s.systemd_services = svcs;
                    refresh_services_listview(s);
                    let txt = format!(
                        "[2] systemd 서비스: 실행 중 {}개 / 전체 {}개 (더블클릭: journalctl 로그)",
                        active_cnt,
                        s.systemd_services.len()
                    );
                    SetWindowTextW(s.ps_lbl_svc_summary, to_wide(&txt).as_ptr());
                }
                Err(err) => {
                    s.systemd_services.clear();
                    refresh_services_listview(s);
                    SetWindowTextW(s.ps_lbl_svc_summary, to_wide(&format!("[2] {}", err)).as_ptr());
                }
            },
            UiEvent::StacksChecked(map) => {
                let installed = map.values().filter(|v| v.starts_with("설치됨")).count();
                s.stack_statuses = map;
                refresh_provision_listview(s);
                let txt = format!(
                    "스택 점검 완료: {}/{}개 설치됨 — 필요한 항목을 체크 후 [선택 항목 원클릭 설치] 클릭",
                    installed,
                    STACK_CATALOG.len()
                );
                SetWindowTextW(s.pv_lbl_summary, to_wide(&txt).as_ptr());
                set_status(s, txt);
            }
            UiEvent::ClusterStatusesLoaded(results) => {
                let mut online = 0usize;
                let mut names_changed = false;
                for (id, res) in results {
                    if let Ok(ref snap) = res {
                        online += 1;
                        if let Some(node) = s.cluster_nodes.iter_mut().find(|n| n.id == id) {
                            if !snap.hostname.is_empty() && node.name != snap.hostname {
                                node.name = snap.hostname.clone();
                                names_changed = true;
                            }
                            if !snap.mac_address.is_empty() && node.mac_address != snap.mac_address {
                                node.mac_address = snap.mac_address.clone();
                                names_changed = true;
                            }
                        }
                    }
                    s.cluster_snapshots.insert(id, res);
                }
                if names_changed {
                    let _ = s.settings.save_cluster_nodes(s.cluster_nodes.clone());
                }
                refresh_cluster_nodes_listview(s);
                sync_selected_cluster_node_distros(s);
                set_status(
                    s,
                    format!("클러스터 PC 상태 갱신 완료: 온라인 {}/{}대", online, s.cluster_nodes.len()),
                );
            }
            UiEvent::ClusterDockerLoaded(node_name, res) => match res {
                Ok(list) => {
                    let running = list.iter().filter(|c| c.is_running).count();
                    s.cluster_remote_docker = list;
                    refresh_cluster_docker_listview(s);
                    set_status(
                        s,
                        format!("[{}] 원격 Docker 조회 완료: 실행 중 {} / 전체 {}개", node_name, running, s.cluster_remote_docker.len()),
                    );
                }
                Err(err) => {
                    s.cluster_remote_docker.clear();
                    refresh_cluster_docker_listview(s);
                    set_status(s, format!("[{}] 원격 Docker 조회 실패: {}", node_name, err));
                }
            },
            UiEvent::ClusterPeersDiscovered(peers) => {
                if peers.is_empty() {
                    let msg = "LAN에서 실행 중인 다른 WSL Manager 에이전트를 찾지 못했습니다.\r\n(대상 PC의 [멀티 PC 관리]에서 [에이전트 시작]을 먼저 켜세요.)".to_string();
                    SetWindowTextW(s.cl_txt_output, to_wide(&msg).as_ptr());
                    set_status(s, "LAN 검색 결과: 발견된 에이전트 없음".to_string());
                } else {
                    let mut lines = vec![format!("=== LAN 자동 검색 결과 ({}대 발견) ===", peers.len())];
                    for p in &peers {
                        let ts = if p.tailscale_ip.is_empty() {
                            String::new()
                        } else {
                            format!(" / Tailscale: {}", p.tailscale_ip)
                        };
                        lines.push(format!("• {}  —  {}:{}{}", p.hostname, p.lan_ip, p.port, ts));
                    }
                    lines.push("".to_string());
                    lines.push("※ 보안을 위해 각 PC에서 [연결 코드 복사] 후 [+ 클립보드 연결 코드로 PC 추가]를 눌러 페어링하세요.".to_string());
                    SetWindowTextW(s.cl_txt_output, to_wide(&lines.join("\r\n")).as_ptr());
                    set_status(s, format!("LAN에서 WSL Manager 에이전트 {}대를 발견했습니다.", peers.len()));
                }
            }
            UiEvent::ClusterOutput(status, out) => {
                SetWindowTextW(s.cl_txt_output, to_wide(&out).as_ptr());
                set_status(s, status);
            }
        }
    }

    if repaint_dashboard && s.active_page == 0 {
        let mut rc: RECT = std::mem::zeroed();
        GetClientRect(s.hwnd, &mut rc);
        let top_area = RECT { left: SIDEBAR_W, top: 48, right: rc.right, bottom: 312 };
        InvalidateRect(s.hwnd, &top_area, 0);
    }
}

unsafe fn handle_command(s: &mut AppState, id: usize, code: u32) {
    // Handle tray dynamic Docker submenu clicks
    if id >= ID_TRAY_DOCKER_BASE {
        let idx = id - ID_TRAY_DOCKER_BASE;
        if let Some(c) = s.tray_menu_docker.get(idx).cloned() {
            if let Some(port) = c.primary_host_port {
                let url = format!("http://localhost:{}", port);
                open_url_in_browser(&url);
                set_status(s, format!("브라우저에서 {} ({}) 열기", c.name, url));
            } else {
                let distro = get_combo_selected_text(s.dk_cmb_distro);
                let target = if !distro.is_empty() {
                    distro
                } else {
                    s.distros.iter().find(|d| d.is_running()).map(|d| d.name.clone()).unwrap_or_default()
                };
                if !target.is_empty() {
                    s.wsl_cli.open_docker_logs(&target, &c.runtime, c.use_root, &c.name);
                }
            }
        }
        return;
    }

    // Handle tray dynamic distro submenu commands (using menu snapshot, 6 actions per distro)
    if id >= ID_TRAY_DISTRO_BASE {
        let offset = id - ID_TRAY_DISTRO_BASE;
        let idx = offset / 6;
        let action = offset % 6;
        if let Some(name) = s.tray_menu_distros.get(idx).cloned() {
            match action {
                0 => {
                    s.wsl_cli.open_terminal(&name);
                    set_status(s, format!("{} 터미널을 열었습니다.", name));
                }
                1 => spawn_distro_action(s, name, 0),
                2 => spawn_distro_action(s, name, 1),
                3 => {
                    s.wsl_cli.open_explorer(&name);
                    set_status(s, format!("{} 탐색기를 열었습니다.", name));
                }
                4 => {
                    s.wsl_cli.open_vscode(&name);
                    set_status(s, format!("{} VS Code를 열었습니다.", name));
                }
                5 => {
                    if let Some(d) = s.distros.iter().find(|x| x.name.eq_ignore_ascii_case(&name)) {
                        if d.internal_ip != "-" && copy_text_to_clipboard(s.hwnd, &d.internal_ip) {
                            set_status(s, format!("{} IP({})를 클립보드에 복사했습니다.", name, d.internal_ip));
                        } else {
                            set_status(s, format!("{} 배포판이 실행 중이 아니거나 IP가 없습니다.", name));
                        }
                    }
                }
                _ => {}
            }
        }
        return;
    }

    match id {
        // Navigation
        ID_NAV_DASHBOARD => switch_page(s, 0),
        ID_NAV_REMOTE => switch_page(s, 6),
        ID_NAV_PORTSVC => switch_page(s, 8),
        ID_NAV_DOCKER => switch_page(s, 5),
        ID_NAV_PORT => switch_page(s, 1),
        ID_NAV_PROVISION => switch_page(s, 9),
        ID_NAV_CLUSTER => switch_page(s, 10),
        ID_NAV_TOOLS => switch_page(s, 7),
        ID_NAV_CONFIG => switch_page(s, 2),
        ID_NAV_BACKUP => switch_page(s, 3),
        ID_NAV_SETTINGS => switch_page(s, 4),

        // Tray global commands
        ID_TRAY_SHOW => show_and_activate(s),
        ID_TRAY_EXIT => {
            s.allow_close = true;
            DestroyWindow(s.hwnd);
        }
        ID_TRAY_SHUTDOWN_ALL | ID_DASH_SHUTDOWN_ALL => {
            set_status(s, "모든 WSL 인스턴스 종료 중...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (_, msg) = cli.shutdown_all();
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                let d = cli.get_distros(true);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(d));
            });
        }
        ID_TRAY_DROPCACHE_ALL | ID_DASH_DROPCACHE_ALL => {
            set_status(s, "실행 중인 WSL 페이지 캐시 정리 중...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (_, _, msg) = cli.drop_cache_all_running();
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
            });
        }

        // Dashboard actions
        ID_DASH_REFRESH => {
            set_status(s, "배포판 목록 새로고침 중...".to_string());
            spawn_refresh_distros(s);
        }
        ID_DASH_ADD_DISTRO => {
            let existing: Vec<String> = s.distros.iter().map(|d| d.name.clone()).collect();
            if let Some(res) = show_add_distro_dialog(s.hwnd, s.icon_app, s.theme.dark, s.wsl_cli.clone(), &existing) {
                set_status(s, res.message);
                spawn_refresh_distros(s);
                if res.launch_terminal && !res.installed_name.is_empty() {
                    s.wsl_cli.open_terminal(&res.installed_name);
                }
            }
        }
        ID_DASH_EXPLORER => {
            if let Some(d) = selected_distro(s) {
                s.wsl_cli.open_explorer(&d.name);
                set_status(s, format!("{} 파일 탐색기를 열었습니다.", d.name));
            } else {
                set_status(s, "탐색기로 열 배포판을 선택하세요.".to_string());
            }
        }
        ID_DASH_VSCODE => {
            if let Some(d) = selected_distro(s) {
                s.wsl_cli.open_vscode(&d.name);
                set_status(s, format!("{} VS Code 원격 창을 열었습니다.", d.name));
            } else {
                set_status(s, "VS Code로 열 배포판을 선택하세요.".to_string());
            }
        }
        ID_DASH_COPY_IP => {
            if let Some(d) = selected_distro(s) {
                if d.internal_ip != "-" && copy_text_to_clipboard(s.hwnd, &d.internal_ip) {
                    set_status(s, format!("{} 내부 IP({})를 클립보드에 복사했습니다.", d.name, d.internal_ip));
                } else {
                    set_status(s, format!("{} 배포판의 활성 IP가 없습니다.", d.name));
                }
            } else {
                set_status(s, "IP를 복사할 배포판을 선택하세요.".to_string());
            }
        }
        ID_DASH_SET_DEFAULT => {
            if let Some(d) = selected_distro(s) {
                let hwnd_val = s.hwnd as usize;
                let ev_q = s.events.clone();
                let cli = s.wsl_cli.clone();
                let name = d.name.clone();
                set_status(s, format!("'{}' 기본 배포판 지정 중...", name));
                std::thread::spawn(move || {
                    let (_, msg) = cli.set_default_distro(&name);
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                    let list = cli.get_distros(true);
                    push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
                });
            } else {
                set_status(s, "기본 배포판으로 지정할 항목을 선택하세요.".to_string());
            }
        }
        ID_DASH_COMPACT_VHDX => {
            let Some(d) = selected_distro(s) else {
                set_status(s, "압축할 배포판을 먼저 선택하세요.".to_string());
                return;
            };
            let Some(vhdx) = d.vhdx_path.clone().filter(|p| !p.is_empty()) else {
                set_status(s, format!("'{}'의 VHDX 경로를 찾을 수 없습니다.", d.name));
                return;
            };
            let prompt = to_wide(&format!(
                "'{}'의 가상 디스크(VHDX)를 압축하시겠습니까?\n\n현재 VHDX 크기: {}\n경로: {}\n\n※ 압축을 위해 실행 중인 모든 WSL이 잠시 종료되며, diskpart 실행을 위한 UAC 승인 창이 1회 표시됩니다.",
                d.name,
                format_bytes(d.vhdx_size_bytes),
                vhdx
            ));
            let title = to_wide("VHDX 디스크 압축 확인");
            if MessageBoxW(s.hwnd, prompt.as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
                return;
            }
            set_status(s, format!("'{}' VHDX 디스크 압축 중... (WSL 종료 및 diskpart 실행)", d.name));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            let name = d.name.clone();
            std::thread::spawn(move || {
                let (ok, msg) = cli.compact_vhdx(&name, &vhdx);
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL 디스크 압축 완료".to_string(), msg));
                } else {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                }
                let list = cli.get_distros(true);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
            });
        }
        ID_DASH_TERM => {
            if let Some(d) = selected_distro(s) {
                s.wsl_cli.open_terminal(&d.name);
                set_status(s, format!("{} 터미널을 열었습니다.", d.name));
            } else {
                set_status(s, "목록에서 배포판을 먼저 선택하세요.".to_string());
            }
        }
        ID_DASH_START => {
            if let Some(d) = selected_distro(s) {
                spawn_distro_action(s, d.name, 0);
            } else {
                set_status(s, "시작할 배포판을 먼저 선택하세요.".to_string());
            }
        }
        ID_DASH_TERMINATE => {
            if let Some(d) = selected_distro(s) {
                spawn_distro_action(s, d.name, 1);
            } else {
                set_status(s, "종료할 배포판을 먼저 선택하세요.".to_string());
            }
        }
        ID_DASH_DROPCACHE => {
            if let Some(d) = selected_distro(s) {
                spawn_distro_action(s, d.name, 2);
            } else {
                set_status(s, "캐시를 정리할 배포판을 먼저 선택하세요.".to_string());
            }
        }
        ID_DASH_DELETE => {
            if let Some(d) = selected_distro(s) {
                let prompt = to_wide(&format!(
                    "정말로 '{}' 배포판을 완전히 삭제(wsl --unregister)하시겠습니까?\n\n모든 파일과 가상 디스크(VHDX)가 영구 삭제되며 복구할 수 없습니다.",
                    d.name
                ));
                let title = to_wide("WSL 배포판 삭제 확인");
                let ans = MessageBoxW(
                    s.hwnd,
                    prompt.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                );
                if ans == IDYES {
                    set_status(s, format!("{} 삭제 중...", d.name));
                    let hwnd_val = s.hwnd as usize;
                    let ev_q = s.events.clone();
                    let cli = s.wsl_cli.clone();
                    let settings = s.settings.clone();
                    let name = d.name.clone();
                    std::thread::spawn(move || {
                        let (ok, msg) = cli.unregister_distro(&name);
                        if ok {
                            let mut cur = settings.current();
                            cur.auto_start_distros.retain(|x| !x.eq_ignore_ascii_case(&name));
                            let _ = settings.save(cur);
                        }
                        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                        let list = cli.get_distros(true);
                        push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
                    });
                }
            } else {
                set_status(s, "삭제할 배포판을 먼저 선택하세요.".to_string());
            }
        }

        // Port Forward actions
        ID_PF_MIRRORED => {
            let enabled = SendMessageW(s.pf_chk_mirrored, BM_GETCHECK, 0, 0) != 0;
            let (_, msg) = s.port_forward.set_mirrored_mode(enabled);
            set_status(s, msg);
        }
        ID_PF_RESTART_WSL => {
            handle_command(s, ID_DASH_SHUTDOWN_ALL, 0);
        }
        ID_PF_AUTOSYNC_CHK => {
            let enabled = SendMessageW(s.pf_chk_autosync, BM_GETCHECK, 0, 0) != 0;
            let distro = get_combo_selected_text(s.pf_cmb_autosync_distro);
            let mut cur = s.settings.current();
            cur.auto_port_sync_enabled = enabled;
            cur.auto_port_sync_distro = distro;
            let _ = s.settings.save(cur);
            set_status(
                s,
                if enabled {
                    "NAT 1:1 포트 자동 동기화를 활성화했습니다.".to_string()
                } else {
                    "NAT 1:1 포트 자동 동기화를 비활성화했습니다.".to_string()
                },
            );
        }
        ID_PF_AUTOSYNC_DISTRO if code == CBN_SELCHANGE => {
            let distro = get_combo_selected_text(s.pf_cmb_autosync_distro);
            let mut cur = s.settings.current();
            cur.auto_port_sync_distro = distro;
            let _ = s.settings.save(cur);
        }
        ID_PF_AUTOSYNC_NOW => {
            let distro = get_combo_selected_text(s.pf_cmb_autosync_distro);
            set_status(s, format!("{} 리스닝 포트 스캔 및 동기화 중...", distro));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let pf = s.port_forward.clone();
            std::thread::spawn(move || {
                let (_, msg) = pf.sync_auto_ports_once(&distro);
                let ports = pf.auto_synced_ports();
                push_ui_event(hwnd_val, &ev_q, UiEvent::AutoPortsUpdated(ports, msg));
                let proxies = pf.get_active_windows_proxies();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ProxiesLoaded(proxies));
            });
        }
        ID_PF_AUTOSYNC_CLEAR => {
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let pf = s.port_forward.clone();
            std::thread::spawn(move || {
                let (_, msg) = pf.clear_auto_synced_ports();
                push_ui_event(hwnd_val, &ev_q, UiEvent::AutoPortsUpdated(Vec::new(), msg));
                let proxies = pf.get_active_windows_proxies();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ProxiesLoaded(proxies));
            });
        }
        ID_PF_ADD_RULE => {
            let proto = get_combo_selected_text(s.pf_cmb_proto);
            let laddr = get_edit_text(s.pf_txt_laddr).trim().to_string();
            let lport: u16 = get_edit_text(s.pf_txt_lport).trim().parse().unwrap_or(0);
            let cport: u16 = get_edit_text(s.pf_txt_cport).trim().parse().unwrap_or(0);
            let distro = get_combo_selected_text(s.pf_cmb_distro);
            let auto_ip = SendMessageW(s.pf_chk_autoip, BM_GETCHECK, 0, 0) != 0;
            let allow_fw = SendMessageW(s.pf_chk_fw, BM_GETCHECK, 0, 0) != 0;

            if lport == 0 || cport == 0 {
                set_status(s, "포트 번호는 1~65535 사이여야 합니다.".to_string());
                return;
            }
            let effective_laddr = if laddr.is_empty() { "0.0.0.0".to_string() } else { laddr };
            if s.manual_rules.iter().any(|r| {
                r.listen_port == lport && r.listen_address.eq_ignore_ascii_case(&effective_laddr)
            }) {
                set_status(s, format!("이미 {}:{} 수신 포트 규칙이 존재합니다.", effective_laddr, lport));
                return;
            }
            let connect_addr = s
                .distros
                .iter()
                .find(|d| d.name.eq_ignore_ascii_case(&distro) && d.internal_ip != "-")
                .map(|d| d.internal_ip.clone())
                .unwrap_or_default();

            let unique_id = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| format!("{:x}", d.as_nanos()))
                .unwrap_or_else(|_| format!("{:x}", s.manual_rules.len() + 1));

            let rule = PortMappingRule {
                id: unique_id,
                protocol: if proto.is_empty() { "tcp".to_string() } else { proto },
                listen_address: effective_laddr,
                listen_port: lport,
                connect_address: connect_addr,
                connect_port: cport,
                distro_name: distro,
                auto_sync_ip: auto_ip,
                allow_firewall: allow_fw,
                is_auto_synced: false,
            };
            s.manual_rules.push(rule);
            let mut cur = s.settings.current();
            cur.port_mapping_rules = s.manual_rules.clone();
            let _ = s.settings.save(cur);
            refresh_manual_rules_listview(s);
            set_status(s, "수동 규칙을 추가했습니다. [IP 동기화 및 Windows 적용]을 눌러 반영하세요.".to_string());
        }
        ID_PF_DEL_RULE => {
            let idx = SendMessageW(s.pf_rules_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
            if idx < 0 || (idx as usize) >= s.manual_rules.len() {
                set_status(s, "삭제할 규칙을 목록에서 선택하세요.".to_string());
                return;
            }
            let rule = s.manual_rules.remove(idx as usize);
            let mut cur = s.settings.current();
            cur.port_mapping_rules = s.manual_rules.clone();
            let _ = s.settings.save(cur);
            refresh_manual_rules_listview(s);

            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let pf = s.port_forward.clone();
            std::thread::spawn(move || {
                let (_, msg) = pf.remove_manual_rule(&rule);
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                let proxies = pf.get_active_windows_proxies();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ProxiesLoaded(proxies));
            });
        }
        ID_PF_APPLY_RULES => {
            let mut rules = s.manual_rules.clone();
            set_status(s, "WSL IP 동기화 및 netsh 규칙 적용 중 (UAC)...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let pf = s.port_forward.clone();
            std::thread::spawn(move || {
                let (_, msg) = pf.apply_manual_rules(&mut rules);
                push_ui_event(hwnd_val, &ev_q, UiEvent::ManualRulesApplied(rules, msg));
            });
        }
        ID_PF_REFRESH_PROXIES => {
            spawn_refresh_proxies(s);
        }

        // .wslconfig bidirectional sync & save
        ID_CFG_MEMORY | ID_CFG_PROCS | ID_CFG_SWAP if code == EN_CHANGE => {
            sync_cfg_gui_to_raw(s);
        }
        ID_CFG_RECLAIM | ID_CFG_NETMODE if code == CBN_SELCHANGE => {
            sync_cfg_gui_to_raw(s);
        }
        ID_CFG_RAW if code == EN_CHANGE => {
            sync_cfg_raw_to_gui(s);
        }
        ID_CFG_RELOAD => {
            load_wslconfig_into_ui(s);
            set_status(s, ".wslconfig 파일을 다시 불러왔습니다.".to_string());
        }
        ID_CFG_SAVE => {
            let raw = get_edit_text(s.cfg_txt_raw);
            match s.wsl_config.save_raw(&raw) {
                Ok(_) => {
                    s.monitor.refresh_memory_limit();
                    set_status(s, ".wslconfig 파일을 안전하게 저장했습니다 (.bak 백업 생성).".to_string());
                }
                Err(e) => set_status(s, format!(".wslconfig 저장 오류: {}", e)),
            }
        }
        ID_CFG_SAVE_RESTART => {
            let raw = get_edit_text(s.cfg_txt_raw);
            match s.wsl_config.save_raw(&raw) {
                Ok(_) => {
                    s.monitor.refresh_memory_limit();
                    handle_command(s, ID_DASH_SHUTDOWN_ALL, 0);
                }
                Err(e) => set_status(s, format!(".wslconfig 저장 오류: {}", e)),
            }
        }

        // Backup & Restore actions
        ID_BK_EXP_BROWSE => {
            let d = get_combo_selected_text(s.bk_cmb_exp_distro);
            let def = if d.is_empty() { "wsl_backup.tar".to_string() } else { format!("{}_backup.tar", d) };
            if let Some(path) = save_tar_dialog(s.hwnd, &def) {
                SetWindowTextW(s.bk_txt_exp_path, to_wide(&path).as_ptr());
            }
        }
        ID_BK_EXP_RUN => {
            let distro = get_combo_selected_text(s.bk_cmb_exp_distro);
            let out = get_edit_text(s.bk_txt_exp_path).trim().to_string();
            if distro.is_empty() || out.is_empty() {
                set_status(s, "내보낼 배포판과 .tar 경로를 입력하세요.".to_string());
                return;
            }
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            push_ui_event(hwnd_val, &ev_q, UiEvent::BackupLog(format!("백업 시작: {} -> {}", distro, out)));
            std::thread::spawn(move || {
                let (ok, msg) = cli.export_distro(&distro, &out);
                push_ui_event(hwnd_val, &ev_q, UiEvent::BackupLog(msg.clone()));
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL 백업 완료".to_string(), msg));
                }
            });
        }
        ID_BK_IMP_LOC_BROWSE => {
            if let Some(dir) = browse_folder_dialog(s.hwnd, "WSL 배포판 설치 폴더 선택") {
                SetWindowTextW(s.bk_txt_imp_loc, to_wide(&dir).as_ptr());
            }
        }
        ID_BK_IMP_TAR_BROWSE => {
            if let Some(file) = open_tar_dialog(s.hwnd) {
                SetWindowTextW(s.bk_txt_imp_tar, to_wide(&file).as_ptr());
                if get_edit_text(s.bk_txt_imp_name).trim().is_empty() {
                    if let Some(stem) = Path::new(&file).file_stem().and_then(|x| x.to_str()) {
                        SetWindowTextW(s.bk_txt_imp_name, to_wide(stem).as_ptr());
                    }
                }
            }
        }
        ID_BK_IMP_RUN => {
            let name = get_edit_text(s.bk_txt_imp_name).trim().to_string();
            let loc = get_edit_text(s.bk_txt_imp_loc).trim().to_string();
            let tar = get_edit_text(s.bk_txt_imp_tar).trim().to_string();
            if name.is_empty() || loc.is_empty() || tar.is_empty() {
                set_status(s, "새 배포판 이름, 설치 폴더, .tar 파일을 모두 지정하세요.".to_string());
                return;
            }
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            push_ui_event(hwnd_val, &ev_q, UiEvent::BackupLog(format!("복원 시작: {} -> {}", tar, name)));
            std::thread::spawn(move || {
                let (ok, msg) = cli.import_distro(&name, &loc, &tar);
                push_ui_event(hwnd_val, &ev_q, UiEvent::BackupLog(msg.clone()));
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL 복원 완료".to_string(), msg));
                    let list = cli.get_distros(true);
                    push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
                }
            });
        }

        // Automation & Settings
        ID_SET_STARTUP | ID_SET_BOOT_MINIMIZED | ID_SET_CLOSE_TO_TRAY | ID_SET_MIN_TO_TRAY | ID_SET_TRAY_NOTIFY => {
            apply_startup_and_tray_settings(s);
        }
        ID_SET_HIDE_NOW => {
            hide_to_tray(s);
        }
        ID_SET_THEME if code == CBN_SELCHANGE => {
            let idx = SendMessageW(s.set_cmb_theme, CB_GETCURSEL, 0, 0);
            let mode = match idx {
                1 => "light",
                2 => "dark",
                _ => "system",
            };
            let palette = ThemePalette::from_mode(mode);
            apply_theme(s, palette);
            let mut cur = s.settings.current();
            cur.theme_mode = mode.to_string();
            let _ = s.settings.save(cur);
            set_status(s, format!("테마를 '{}' 모드로 적용했습니다.", mode));
        }
        ID_SET_SAVE => {
            save_settings_from_ui(s);
        }
        ID_SET_KEEP_AWAKE => {
            let enabled = SendMessageW(s.set_chk_keep_awake, BM_GETCHECK, 0, 0) != 0;
            set_keep_awake(enabled);
            let mut cur = s.settings.current();
            cur.keep_awake_enabled = enabled;
            let _ = s.settings.save(cur);
            set_status(
                s,
                if enabled {
                    "절전 모드 방지(Keep-Awake)를 활성화했습니다.".to_string()
                } else {
                    "절전 모드 방지(Keep-Awake)를 해제했습니다.".to_string()
                },
            );
        }
        ID_SET_WEBHOOK_TEST => {
            let url = get_edit_text(s.set_txt_webhook).trim().to_string();
            if url.is_empty() {
                set_status(s, "Discord 또는 Telegram 웹훅 URL을 먼저 입력하세요.".to_string());
                return;
            }
            set_status(s, "테스트 웹훅 알림 전송 중...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            std::thread::spawn(move || {
                let (ok, msg) = send_webhook_alert(
                    &url,
                    "WSL Manager 테스트 알림",
                    "Discord / Telegram 웹훅 알림이 정상적으로 연동되었습니다!",
                );
                let out = if ok { format!("웹훅 테스트 성공: {}", msg) } else { format!("웹훅 테스트 실패: {}", msg) };
                push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(out));
            });
        }
        ID_SET_AB_BROWSE => {
            if let Some(dir) = browse_folder_dialog(s.hwnd, "예약 자동 백업(.tar)을 저장할 폴더 선택") {
                SetWindowTextW(s.set_txt_ab_dir, to_wide(&dir).as_ptr());
            }
        }
        ID_SET_RUN_AUTOSTART => {
            save_settings_from_ui(s);
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let auto_svc = s.automation.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let logs = auto_svc.ensure_auto_start_distros("수동 실행");
                if logs.is_empty() {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog("자동 기동 대상 중 Stopped 상태인 배포판이 없습니다.".to_string()));
                } else {
                    for l in logs {
                        push_ui_event(hwnd_val, &ev_q, UiEvent::AutomationLog(l));
                    }
                }
                let list = cli.get_distros(true);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
            });
        }

        // Docker Services actions
        ID_DK_DISTRO if code == CBN_SELCHANGE => {
            spawn_refresh_docker(s);
        }
        ID_DK_ONLY_RUNNING => {
            refresh_docker_listview(s);
        }
        ID_DK_REFRESH => {
            spawn_refresh_docker(s);
        }
        ID_DK_START => {
            if let Some(c) = selected_docker_container(s) {
                spawn_docker_action(s, c, "start");
            } else {
                set_status(s, "시작할 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_STOP => {
            if let Some(c) = selected_docker_container(s) {
                spawn_docker_action(s, c, "stop");
            } else {
                set_status(s, "중지할 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_RESTART => {
            if let Some(c) = selected_docker_container(s) {
                spawn_docker_action(s, c, "restart");
            } else {
                set_status(s, "재시작할 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_LOGS => {
            if let Some(c) = selected_docker_container(s) {
                let distro = get_combo_selected_text(s.dk_cmb_distro);
                s.wsl_cli.open_docker_logs(&distro, &c.runtime, c.use_root, &c.name);
                set_status(s, format!("'{}' 실시간 로그를 열었습니다.", c.name));
            } else {
                set_status(s, "로그를 볼 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_SHELL => {
            if let Some(c) = selected_docker_container(s) {
                if !c.is_running() {
                    set_status(s, "실행 중인 컨테이너만 셸에 접속할 수 있습니다.".to_string());
                    return;
                }
                let distro = get_combo_selected_text(s.dk_cmb_distro);
                s.wsl_cli.open_docker_shell(&distro, &c.runtime, c.use_root, &c.name);
                set_status(s, format!("'{}' 컨테이너 셸에 접속했습니다.", c.name));
            } else {
                set_status(s, "셸에 접속할 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_BROWSER => {
            if let Some(c) = selected_docker_container(s) {
                if let Some(port) = c.primary_host_port {
                    let url = format!("http://localhost:{}", port);
                    open_url_in_browser(&url);
                    set_status(s, format!("브라우저에서 {} 열기", url));
                } else {
                    set_status(s, format!("'{}' 컨테이너에 매핑된 호스트 포트가 없습니다.", c.name));
                }
            } else {
                set_status(s, "브라우저로 열 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_REMOVE => {
            if let Some(c) = selected_docker_container(s) {
                let prompt = to_wide(&format!(
                    "정말로 '{}' 컨테이너를 삭제(rm -f)하시겠습니까?",
                    c.name
                ));
                let title = to_wide("Docker 컨테이너 삭제 확인");
                if MessageBoxW(s.hwnd, prompt.as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES {
                    spawn_docker_action(s, c, "rm");
                }
            } else {
                set_status(s, "삭제할 컨테이너를 선택하세요.".to_string());
            }
        }
        ID_DK_STACK_START => {
            spawn_docker_stack_action(s, "start");
        }
        ID_DK_STACK_STOP => {
            spawn_docker_stack_action(s, "stop");
        }
        ID_DK_STATS => {
            let distro = get_combo_selected_text(s.dk_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 WSL 배포판을 먼저 선택하세요.".to_string());
                return;
            }
            let rt = s.docker_runtime.clone();
            let use_root = s.docker_containers.first().map(|c| c.use_root).unwrap_or(false);
            set_status(s, "Docker 컨테이너 CPU/RAM 스냅샷 측정 중 (1회성 stats)...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let res = cli.get_docker_stats(&distro, &rt, use_root);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DockerStatsLoaded(res));
            });
        }
        ID_DK_PRUNE => {
            let distro = get_combo_selected_text(s.dk_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 WSL 배포판을 먼저 선택하세요.".to_string());
                return;
            }
            let rt = s.docker_runtime.clone();
            let use_root = s.docker_containers.first().map(|c| c.use_root).unwrap_or(false);
            let df_info = s.wsl_cli.get_docker_disk_usage(&distro, &rt, use_root);
            let prompt_str = if df_info.is_empty() {
                format!(
                    "'{}'의 미사용 Docker 리소스(중지된 컨테이너, 댕글링 이미지, 미사용 네트워크/빌드 캐시)를 정리(docker system prune -f)하시겠습니까?",
                    distro
                )
            } else {
                format!(
                    "현재 Docker 디스크 현황:\n{}\n\n미사용 컨테이너·이미지·캐시를 정리(docker system prune -f)하시겠습니까?",
                    df_info
                )
            };
            let title = to_wide("Docker 미사용 용량 정리 확인");
            if MessageBoxW(s.hwnd, to_wide(&prompt_str).as_ptr(), title.as_ptr(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES {
                return;
            }
            set_status(s, "Docker 미사용 리소스 정리 중...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (ok, msg) = cli.prune_docker(&distro, &rt, use_root);
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("Docker 용량 정리 완료".to_string(), msg));
                } else {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                }
                let res = cli.get_docker_containers(&distro);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DockerLoaded(res));
            });
        }

        // === Remote Access (SSH / SFTP Host & Client) ===
        ID_REM_DISTRO if code == CBN_SELCHANGE => {
            spawn_refresh_remote_status(s);
        }
        ID_REM_REFRESH => {
            set_status(s, "SSH / SFTP 원격 접속 상태 점검 중...".to_string());
            spawn_refresh_remote_status(s);
        }
        ID_REM_SETUP_WSL => {
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            let port: u16 = get_edit_text(s.rem_txt_port).trim().parse().unwrap_or(2222);
            let allow_pw = SendMessageW(s.rem_chk_allow_pw, BM_GETCHECK, 0, 0) != 0;
            if distro.is_empty() {
                set_status(s, "대상 WSL 배포판을 선택하세요.".to_string());
                return;
            }
            let mut cur = s.settings.current();
            cur.ssh_host_distro = distro.clone();
            cur.ssh_host_port = port;
            let _ = s.settings.save(cur);

            set_status(
                s,
                format!("'{}'에 OpenSSH/SFTP 설치·설정 및 Windows 방화벽 개방 중 (최초 설치 시 10~30초 소요)...", distro),
            );
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let rem = s.remote_access.clone();
            std::thread::spawn(move || {
                let (ok, msg) = rem.setup_wsl_ssh_sftp(&distro, port, allow_pw);
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL SSH/SFTP 원격 접속 준비 완료".to_string(), msg));
                } else {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                }
                let st = rem.inspect_status(&distro, port);
                push_ui_event(hwnd_val, &ev_q, UiEvent::RemoteStatusLoaded(st));
            });
        }
        ID_REM_STOP_WSL => {
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            let port: u16 = get_edit_text(s.rem_txt_port).trim().parse().unwrap_or(2222);
            set_status(s, format!("'{}' SSH 서버 중지 및 포트 {} 닫는 중...", distro, port));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let rem = s.remote_access.clone();
            std::thread::spawn(move || {
                let (_, msg) = rem.disable_wsl_ssh_sftp(&distro, port);
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                let st = rem.inspect_status(&distro, port);
                push_ui_event(hwnd_val, &ev_q, UiEvent::RemoteStatusLoaded(st));
            });
        }
        ID_REM_COPY_SSH => {
            if let Some(ref st) = s.last_remote_status {
                let cmd = st.ssh_command();
                copy_text_to_clipboard(s.hwnd, &cmd);
                set_status(s, format!("SSH 접속 명령 복사됨: {}", cmd));
            }
        }
        ID_REM_COPY_SFTP => {
            if let Some(ref st) = s.last_remote_status {
                let cmd = st.sftp_command();
                copy_text_to_clipboard(s.hwnd, &cmd);
                set_status(s, format!("SFTP 접속 명령 복사됨: {}", cmd));
            }
        }
        ID_REM_ADD_KEY_FILE => {
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 배포판을 선택하세요.".to_string());
                return;
            }
            if let Some(path) = open_any_file_dialog(
                s.hwnd,
                "등록할 SSH 공개키(.pub) 파일 선택",
                "SSH 공개키 (*.pub)\0*.pub\0모든 파일 (*.*)\0*.*\0",
            ) {
                match std::fs::read_to_string(&path) {
                    Ok(key_txt) => {
                        let (_, msg) = s.remote_access.add_wsl_authorized_key(&distro, &key_txt);
                        set_status(s, msg);
                    }
                    Err(e) => set_status(s, format!("공개키 파일 읽기 실패: {}", e)),
                }
            }
        }
        ID_REM_ADD_KEY_CLIP => {
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 배포판을 선택하세요.".to_string());
                return;
            }
            if let Some(clip) = get_clipboard_text(s.hwnd) {
                let (_, msg) = s.remote_access.add_wsl_authorized_key(&distro, &clip);
                set_status(s, msg);
            } else {
                set_status(s, "클립보드에 SSH 공개키 텍스트가 없습니다.".to_string());
            }
        }
        ID_REM_WIN_ENABLE => {
            set_status(s, "Windows 자체 OpenSSH 서버(포트 22) 설치 및 시작 중 (UAC)...".to_string());
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            let port: u16 = get_edit_text(s.rem_txt_port).trim().parse().unwrap_or(2222);
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let rem = s.remote_access.clone();
            std::thread::spawn(move || {
                let (ok, msg) = rem.enable_windows_openssh();
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("Windows OpenSSH 활성화".to_string(), msg));
                } else {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                }
                let st = rem.inspect_status(&distro, port);
                push_ui_event(hwnd_val, &ev_q, UiEvent::RemoteStatusLoaded(st));
            });
        }
        ID_REM_WIN_DISABLE => {
            set_status(s, "Windows 자체 OpenSSH 서버 중지 중 (UAC)...".to_string());
            let distro = get_combo_selected_text(s.rem_cmb_distro);
            let port: u16 = get_edit_text(s.rem_txt_port).trim().parse().unwrap_or(2222);
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let rem = s.remote_access.clone();
            std::thread::spawn(move || {
                let (_, msg) = rem.disable_windows_openssh();
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
                let st = rem.inspect_status(&distro, port);
                push_ui_event(hwnd_val, &ev_q, UiEvent::RemoteStatusLoaded(st));
            });
        }
        ID_REM_WIN_COPY => {
            if let Some(ref st) = s.last_remote_status {
                let cmd = st.win_ssh_command();
                copy_text_to_clipboard(s.hwnd, &cmd);
                set_status(s, format!("Windows SSH 접속 명령 복사됨: {}", cmd));
            }
        }
        ID_REM_TS_SETUP => {
            let (_, msg) = s.remote_access.setup_or_connect_tailscale();
            set_status(s, msg);
        }
        ID_REM_TS_COPY_SSH => {
            if let Some(ref st) = s.last_remote_status {
                let cmd = st.tailscale_ssh_command();
                if cmd.is_empty() {
                    set_status(s, "Tailscale이 연결되어 있지 않습니다. 먼저 [Tailscale 설치·로그인]을 실행하세요.".to_string());
                } else {
                    copy_text_to_clipboard(s.hwnd, &cmd);
                    set_status(s, format!("Tailscale 외부 SSH 명령 복사됨: {}", cmd));
                }
            }
        }
        ID_REM_TS_COPY_SFTP => {
            if let Some(ref st) = s.last_remote_status {
                let cmd = st.tailscale_sftp_command();
                if cmd.is_empty() {
                    set_status(s, "Tailscale이 연결되어 있지 않습니다.".to_string());
                } else {
                    copy_text_to_clipboard(s.hwnd, &cmd);
                    set_status(s, format!("Tailscale 외부 SFTP 명령 복사됨: {}", cmd));
                }
            }
        }
        ID_REM_CLI_KEY_BROWSE => {
            if let Some(file) = open_any_file_dialog(
                s.hwnd,
                "SSH 개인키 파일 선택",
                "모든 파일 (*.*)\0*.*\0PEM 키 (*.pem)\0*.pem\0",
            ) {
                SetWindowTextW(s.rem_txt_cli_key, to_wide(&file).as_ptr());
            }
        }
        ID_REM_CLI_ADD => {
            let name = get_edit_text(s.rem_txt_cli_name).trim().to_string();
            let host = get_edit_text(s.rem_txt_cli_host).trim().to_string();
            let port: u16 = get_edit_text(s.rem_txt_cli_port).trim().parse().unwrap_or(22);
            let username = get_edit_text(s.rem_txt_cli_user).trim().to_string();
            let key_path = get_edit_text(s.rem_txt_cli_key).trim().to_string();
            if name.is_empty() || host.is_empty() || username.is_empty() {
                set_status(s, "이름, 호스트, 사용자명을 모두 입력하세요.".to_string());
                return;
            }
            s.ssh_profiles.push(SshProfile {
                id: format!("ssh_{}", default_id()),
                name: name.clone(),
                group: "기본".to_string(),
                host,
                port,
                username,
                key_path,
                initial_path: String::new(),
            });
            let _ = s.settings.save_ssh_profiles(s.ssh_profiles.clone());
            refresh_ssh_profiles_listview(s);
            set_status(s, format!("원격 서버 '{}' 프로필을 추가했습니다.", name));
        }
        ID_REM_CLI_IMPORT => {
            let imported = import_ssh_config_profiles();
            let mut added = 0usize;
            for p in imported {
                let dup = s.ssh_profiles.iter().any(|e| {
                    e.host.eq_ignore_ascii_case(&p.host)
                        && e.port == p.port
                        && e.username.eq_ignore_ascii_case(&p.username)
                });
                if !dup {
                    s.ssh_profiles.push(p);
                    added += 1;
                }
            }
            if added > 0 {
                let _ = s.settings.save_ssh_profiles(s.ssh_profiles.clone());
                refresh_ssh_profiles_listview(s);
                set_status(s, format!("~/.ssh/config에서 원격 서버 {}개를 가져왔습니다.", added));
            } else {
                set_status(s, "~/.ssh/config에 새로 가져올 서버가 없습니다.".to_string());
            }
        }
        ID_REM_CLI_SSH => {
            if let Some(p) = selected_ssh_profile(s) {
                open_ssh_client(&p);
                set_status(s, format!("SSH 터미널 열기: {}@{}:{}", p.username, p.host, p.port));
            } else {
                set_status(s, "접속할 서버를 목록에서 선택하세요.".to_string());
            }
        }
        ID_REM_CLI_SFTP => {
            if let Some(p) = selected_ssh_profile(s) {
                open_sftp_client(&p);
                set_status(s, format!("SFTP 세션 열기: {}@{}:{}", p.username, p.host, p.port));
            } else {
                set_status(s, "SFTP로 접속할 서버를 목록에서 선택하세요.".to_string());
            }
        }
        ID_REM_CLI_UPLOAD => {
            let Some(p) = selected_ssh_profile(s) else {
                set_status(s, "업로드할 대상 서버를 선택하세요.".to_string());
                return;
            };
            if let Some(local_file) = open_any_file_dialog(
                s.hwnd,
                "원격 서버로 업로드할 파일 선택",
                "모든 파일 (*.*)\0*.*\0",
            ) {
                run_scp_upload(&p, &local_file, &p.initial_path);
                set_status(s, format!("SCP 업로드 시작: {} -> {}@{}", local_file, p.username, p.host));
            }
        }
        ID_REM_CLI_DOWNLOAD => {
            let Some(p) = selected_ssh_profile(s) else {
                set_status(s, "다운로드할 대상 서버를 선택하세요.".to_string());
                return;
            };
            let remote_hint = get_edit_text(s.rem_txt_cli_key).trim().to_string();
            let remote_path = if remote_hint.starts_with('/') || remote_hint.starts_with("~/") {
                remote_hint
            } else {
                "~/*".to_string()
            };
            if let Some(local_dir) = browse_folder_dialog(s.hwnd, "다운로드 저장할 로컬 폴더 선택") {
                run_scp_download(&p, &remote_path, &local_dir);
                set_status(s, format!("SCP 다운로드 시작: {} -> {}", remote_path, local_dir));
            }
        }
        ID_REM_CLI_DEL => {
            let idx = SendMessageW(s.rem_cli_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
            if idx >= 0 && (idx as usize) < s.ssh_profiles.len() {
                let removed = s.ssh_profiles.remove(idx as usize);
                let _ = s.settings.save_ssh_profiles(s.ssh_profiles.clone());
                refresh_ssh_profiles_listview(s);
                set_status(s, format!("원격 서버 '{}' 프로필을 삭제했습니다.", removed.name));
            } else {
                set_status(s, "삭제할 서버를 목록에서 선택하세요.".to_string());
            }
        }

        // === WSL Power Tools ===
        ID_TL_DISTRO if code == CBN_SELCHANGE => {
            spawn_load_wsl_conf(s);
        }
        ID_TL_PASSWD => {
            let distro = get_combo_selected_text(s.tl_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 배포판을 선택하세요.".to_string());
                return;
            }
            s.wsl_cli.open_passwd_terminal(&distro);
            set_status(s, format!("'{}' 리눅스 사용자 비밀번호 변경 터미널을 열었습니다.", distro));
        }
        ID_TL_WSL_STATUS => {
            set_status(s, "WSL 시스템 버전 및 상태 조회 중...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let out = cli.get_wsl_system_status();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput("WSL 시스템 상태 조회 완료".to_string(), out));
            });
        }
        ID_TL_WSL_UPDATE => {
            set_status(s, "WSL 커널/런타임 업데이트 실행 중 (wsl --update)...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (_, msg) = cli.update_wsl();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput(msg.clone(), msg));
            });
        }
        ID_TL_WSL_VER2 => {
            let (_, msg) = s.wsl_cli.set_default_wsl_version_2();
            set_status(s, msg);
        }
        ID_TL_DIR_BROWSE => {
            if let Some(dir) = browse_folder_dialog(s.hwnd, "배포판 이동/복제 대상 폴더 선택 (예: D:\\WSL\\Ubuntu)") {
                SetWindowTextW(s.tl_txt_target_dir, to_wide(&dir).as_ptr());
            }
        }
        ID_TL_MOVE => {
            let distro = get_combo_selected_text(s.tl_cmb_distro);
            let target_dir = get_edit_text(s.tl_txt_target_dir).trim().to_string();
            if distro.is_empty() || target_dir.is_empty() {
                set_status(s, "이동할 배포판과 대상 폴더를 지정하세요.".to_string());
                return;
            }
            let prompt = format!(
                "'{}' 배포판을 '{}' 경로로 이동하시겠습니까?\n(백업 → 등록 해제 → 새 위치 가져오기 순으로 안전하게 진행되며, 용량에 따라 수 분 소요됩니다.)",
                distro, target_dir
            );
            if MessageBoxW(
                s.hwnd,
                to_wide(&prompt).as_ptr(),
                to_wide("WSL 배포판 드라이브 이동").as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            ) != IDYES
            {
                return;
            }
            set_status(s, format!("'{}' 배포판 이동 중... 완료될 때까지 기다려주세요.", distro));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (ok, msg) = cli.move_distro(&distro, &target_dir);
                push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput(msg.clone(), msg.clone()));
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL 배포판 이동 완료".to_string(), msg));
                }
                let list = cli.get_distros(true);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
            });
        }
        ID_TL_CLONE => {
            let distro = get_combo_selected_text(s.tl_cmb_distro);
            let new_name = get_edit_text(s.tl_txt_new_name).trim().to_string();
            let target_dir = get_edit_text(s.tl_txt_target_dir).trim().to_string();
            if distro.is_empty() || new_name.is_empty() || target_dir.is_empty() {
                set_status(s, "원본 배포판, 복제할 새 이름, 대상 폴더를 모두 입력하세요.".to_string());
                return;
            }
            set_status(s, format!("'{}' -> '{}' 복제 진행 중...", distro, new_name));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            let cli = s.wsl_cli.clone();
            std::thread::spawn(move || {
                let (ok, msg) = cli.clone_distro(&distro, &new_name, &target_dir);
                push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput(msg.clone(), msg.clone()));
                if ok {
                    push_ui_event(hwnd_val, &ev_q, UiEvent::Notify("WSL 배포판 복제 완료".to_string(), msg));
                }
                let list = cli.get_distros(true);
                push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
            });
        }
        ID_TL_CONF_LOAD => {
            spawn_load_wsl_conf(s);
            set_status(s, "/etc/wsl.conf 불러오기 중...".to_string());
        }
        ID_TL_CONF_SYSTEMD => {
            let distro = get_combo_selected_text(s.tl_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 배포판을 선택하세요.".to_string());
                return;
            }
            let (_, msg) = s.wsl_cli.enable_systemd_in_distro(&distro);
            set_status(s, msg);
            spawn_load_wsl_conf(s);
        }
        ID_TL_CONF_SAVE => {
            let distro = get_combo_selected_text(s.tl_cmb_distro);
            let content = get_edit_text(s.tl_txt_conf);
            let (_, msg) = s.wsl_cli.save_etc_wsl_conf(&distro, &content);
            set_status(s, msg);
        }
        ID_TL_PRESET_DF => {
            SetWindowTextW(s.tl_txt_cmd, to_wide("df -h").as_ptr());
            spawn_run_tool_cmd(s, "df -h".to_string(), false);
        }
        ID_TL_PRESET_FREE => {
            SetWindowTextW(s.tl_txt_cmd, to_wide("free -h").as_ptr());
            spawn_run_tool_cmd(s, "free -h".to_string(), false);
        }
        ID_TL_PRESET_PORTS => {
            SetWindowTextW(s.tl_txt_cmd, to_wide("ss -tlnp").as_ptr());
            spawn_run_tool_cmd(s, "ss -tlnp".to_string(), true);
        }
        ID_TL_PRESET_APT => {
            SetWindowTextW(s.tl_txt_cmd, to_wide("apt-get update && apt list --upgradable 2>/dev/null").as_ptr());
            spawn_run_tool_cmd(s, "apt-get update && apt list --upgradable 2>/dev/null".to_string(), true);
        }
        ID_TL_PRESET_USB => {
            set_status(s, "Windows USB 장치 목록 조회 중 (usbipd list)...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            std::thread::spawn(move || {
                let text = match list_usb_devices() {
                    Ok(list) if list.is_empty() => "연결 가능한 USB 장치가 없습니다.".to_string(),
                    Ok(list) => {
                        let mut lines = vec!["=== Windows USB 장치 목록 (usbipd-win) ===".to_string()];
                        for u in list {
                            lines.push(format!("{}  |  {}  |  {}  [{}]", u.busid, u.vid_pid, u.device, u.state));
                        }
                        lines.push("".to_string());
                        lines.push("※ 웹 대시보드 [USB (usbipd)] 탭에서 원클릭 WSL 연결/해제가 가능합니다.".to_string());
                        lines.join("\r\n")
                    }
                    Err(e) => e,
                };
                push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput("USB 장치 조회 완료".to_string(), text));
            });
        }
        ID_TL_CMD_RUN => {
            let cmd = get_edit_text(s.tl_txt_cmd).trim().to_string();
            let as_root = SendMessageW(s.tl_chk_root, BM_GETCHECK, 0, 0) != 0;
            spawn_run_tool_cmd(s, cmd, as_root);
        }

        // === Ports & Systemd Services ===
        ID_PS_DISTRO if code == CBN_SELCHANGE => {
            spawn_refresh_ports_and_services(s);
        }
        ID_PS_REFRESH => {
            set_status(s, "열린 포트 및 systemd 서비스 목록 새로고침 중...".to_string());
            spawn_refresh_ports_and_services(s);
        }
        ID_PS_KILL_TERM => spawn_kill_selected_port(s, false),
        ID_PS_KILL_FORCE => spawn_kill_selected_port(s, true),
        ID_PS_OPEN_BROWSER => {
            if let Some(p) = selected_listening_port(s) {
                let url = format!("http://localhost:{}", p.port);
                open_url_in_browser(&url);
                set_status(s, format!("브라우저 열기: {}", url));
            } else {
                set_status(s, "브라우저로 열 포트를 선택하세요.".to_string());
            }
        }
        ID_PS_CHK_IMPORTANT => {
            refresh_services_listview(s);
        }
        ID_PS_SVC_START => spawn_systemd_action(s, "start"),
        ID_PS_SVC_STOP => spawn_systemd_action(s, "stop"),
        ID_PS_SVC_RESTART => spawn_systemd_action(s, "restart"),
        ID_PS_SVC_ENABLE => spawn_systemd_action(s, "enable"),
        ID_PS_SVC_DISABLE => spawn_systemd_action(s, "disable"),
        ID_PS_SVC_LOGS => {
            if let Some(svc) = selected_systemd_service(s) {
                let distro = get_combo_selected_text(s.ps_cmb_distro);
                open_systemd_logs(&distro, &svc.unit);
                set_status(s, format!("'{}' 실시간 로그(journalctl -f)를 열었습니다.", svc.unit));
            } else {
                set_status(s, "로그를 볼 서비스를 목록에서 선택하세요.".to_string());
            }
        }
        ID_PS_SVC_ENABLE_SYSTEMD => {
            let distro = get_combo_selected_text(s.ps_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 배포판을 선택하세요.".to_string());
                return;
            }
            let (_, msg) = s.wsl_cli.enable_systemd_in_distro(&distro);
            set_status(s, msg);
        }

        // === Stack Provisioning ===
        ID_PV_DISTRO if code == CBN_SELCHANGE => {
            spawn_check_stacks(s);
        }
        ID_PV_CHECK => {
            set_status(s, "설치된 개발/서버 스택 점검 중...".to_string());
            spawn_check_stacks(s);
        }
        ID_PV_SEL_ALL => {
            for i in 0..STACK_CATALOG.len() {
                lv_set_checked(s.pv_list, i as i32, true);
            }
        }
        ID_PV_SEL_NONE => {
            for i in 0..STACK_CATALOG.len() {
                lv_set_checked(s.pv_list, i as i32, false);
            }
        }
        ID_PV_PRESET_SERVER => {
            let preset = ["base-utils", "docker", "openssh", "nginx", "postgres-redis"];
            for (i, item) in STACK_CATALOG.iter().enumerate() {
                lv_set_checked(s.pv_list, i as i32, preset.contains(&item.id));
            }
            set_status(s, "웹/API 서버 추천 프리셋을 선택했습니다 (유틸, Docker, OpenSSH, Nginx, PostgreSQL+Redis).".to_string());
        }
        ID_PV_PRESET_DEV => {
            let preset = ["base-utils", "docker", "nodejs", "python", "modern-cli", "openssh"];
            for (i, item) in STACK_CATALOG.iter().enumerate() {
                lv_set_checked(s.pv_list, i as i32, preset.contains(&item.id));
            }
            set_status(s, "개발 머신 추천 프리셋을 선택했습니다 (유틸, Docker, Node LTS, Python+uv, 모던 CLI, OpenSSH).".to_string());
        }
        ID_PV_INSTALL => {
            let distro = get_combo_selected_text(s.pv_cmb_distro);
            if distro.is_empty() {
                set_status(s, "대상 WSL 배포판을 선택하세요.".to_string());
                return;
            }
            let mut selected = Vec::new();
            for (i, item) in STACK_CATALOG.iter().enumerate() {
                if lv_is_checked(s.pv_list, i as i32) {
                    selected.push(item.id.to_string());
                }
            }
            let (_, msg) = launch_stack_provisioning(&distro, &selected);
            set_status(s, msg);
        }

        // === Multi-PC Cluster Management ===
        ID_CL_AUTOSTART => {
            let checked = SendMessageW(s.cl_chk_autostart, BM_GETCHECK, 0, 0) != 0;
            let port: u16 = get_edit_text(s.cl_txt_port).trim().parse().unwrap_or(19480);
            let mut cur = s.settings.current();
            cur.cluster_agent_enabled = checked;
            cur.cluster_agent_port = port;
            let _ = s.settings.save(cur);
            set_status(
                s,
                if checked {
                    "부팅 시 멀티 PC 원격 에이전트 자동 시작을 켰습니다.".to_string()
                } else {
                    "부팅 시 멀티 PC 원격 에이전트 자동 시작을 껐습니다.".to_string()
                },
            );
        }
        ID_CL_START_AGENT => {
            let port: u16 = get_edit_text(s.cl_txt_port).trim().parse().unwrap_or(19480);
            let mut cur = s.settings.current();
            cur.cluster_agent_port = port;
            cur.cluster_agent_enabled = true;
            let _ = s.settings.save(cur);
            SendMessageW(s.cl_chk_autostart, BM_SETCHECK, 1, 0);

            let (_, msg) = s.cluster_agent.start(port, true);
            update_cluster_agent_label(s);
            set_status(s, msg);
        }
        ID_CL_STOP_AGENT => {
            let mut cur = s.settings.current();
            cur.cluster_agent_enabled = false;
            let _ = s.settings.save(cur);
            SendMessageW(s.cl_chk_autostart, BM_SETCHECK, 0, 0);

            let (_, msg) = s.cluster_agent.stop(true);
            update_cluster_agent_label(s);
            set_status(s, msg);
        }
        ID_CL_REGEN_TOKEN => {
            let prompt = "보안 토큰을 재발급하면 기존에 페어링된 다른 PC에서 연결 코드를 다시 등록해야 합니다.\n재발급하시겠습니까?";
            if MessageBoxW(
                s.hwnd,
                to_wide(prompt).as_ptr(),
                to_wide("에이전트 토큰 재발급").as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            ) != IDYES
            {
                return;
            }
            let _ = s.cluster_agent.regenerate_token();
            update_cluster_agent_label(s);
            set_status(s, "새 보안 토큰을 발급했습니다. [연결 코드 복사]로 새 코드를 공유하세요.".to_string());
        }
        ID_CL_COPY_LAN => {
            let token = s.cluster_agent.ensure_token();
            let port = s.settings.current().cluster_agent_port;
            let lan = RemoteAccessService::detect_lan_ip();
            let code = build_pairing_code(&lan, port, &token);
            copy_text_to_clipboard(s.hwnd, &code);
            set_status(s, format!("LAN 연결 코드 복사 완료 ({}:{}) — 다른 PC에서 붙여넣어 추가하세요.", lan, port));
        }
        ID_CL_COPY_TS => {
            let token = s.cluster_agent.ensure_token();
            let port = s.settings.current().cluster_agent_port;
            let st = s.remote_access.inspect_status("", 2222);
            if st.tailscale_ip.is_empty() {
                set_status(s, "Tailscale이 연결되어 있지 않습니다. [SSH · SFTP 원격] 탭에서 먼저 Tailscale을 연결하세요.".to_string());
                return;
            }
            let code = build_pairing_code(&st.tailscale_ip, port, &token);
            copy_text_to_clipboard(s.hwnd, &code);
            set_status(s, format!("Tailscale 연결 코드 복사 완료 ({}:{}) — 집/회사 밖 PC에서 붙여넣어 추가하세요.", st.tailscale_ip, port));
        }
        ID_CL_OPEN_WEB => {
            let port = s.settings.current().cluster_agent_port;
            let token = s.cluster_agent.ensure_token();
            if !s.cluster_agent.is_running() {
                let (ok, msg) = s.cluster_agent.start(port, false);
                update_cluster_agent_label(s);
                if !ok {
                    set_status(s, msg);
                    return;
                }
            }
            let url = format!("http://127.0.0.1:{}/?token={}", port, token);
            open_url_in_browser(&url);
            set_status(s, format!("웹 대시보드를 열었습니다 (포트 {}). 폰/다른 PC에서도 LAN 또는 Tailscale IP로 접속 가능!", port));
        }
        ID_CL_COPY_WEB_URL => {
            let port = s.settings.current().cluster_agent_port;
            let token = s.cluster_agent.ensure_token();
            let ts_ip = crate::remote_access::quick_tailscale_ip();
            let host = if !ts_ip.is_empty() {
                ts_ip
            } else {
                RemoteAccessService::detect_lan_ip()
            };
            let url = format!("http://{}:{}/?token={}", host, port, token);
            copy_text_to_clipboard(s.hwnd, &url);
            set_status(s, format!("원클릭 웹 대시보드 링크 복사됨 (http://{}:{}/) — 폰·브라우저에서 바로 열 수 있습니다.", host, port));
        }
        ID_CL_QR_CODE => {
            let port = s.settings.current().cluster_agent_port;
            let token = s.cluster_agent.ensure_token();
            if !s.cluster_agent.is_running() {
                let _ = s.cluster_agent.start(port, false);
                update_cluster_agent_label(s);
            }
            let ts_ip = crate::remote_access::quick_tailscale_ip();
            let host = if !ts_ip.is_empty() {
                ts_ip
            } else {
                RemoteAccessService::detect_lan_ip()
            };
            let url = format!("http://{}:{}/?token={}", host, port, token);
            show_qr_dialog(s.hwnd, &url, s.theme.dark);
        }
        ID_CL_TAILREMOTE => {
            let (_, msg) = launch_or_open_tailremote();
            set_status(s, msg);
        }
        ID_CL_ADD_CLIP => {
            let Some(clip) = get_clipboard_text(s.hwnd) else {
                set_status(s, "클립보드에 연결 코드(wslm://...)가 없습니다.".to_string());
                return;
            };
            match parse_pairing_code(&clip) {
                Ok(node) => {
                    if let Some(existing) = s.cluster_nodes.iter_mut().find(|n| {
                        n.host.eq_ignore_ascii_case(&node.host) && n.port == node.port
                    }) {
                        existing.token = node.token;
                    } else {
                        s.cluster_nodes.push(node);
                    }
                    let _ = s.settings.save_cluster_nodes(s.cluster_nodes.clone());
                    refresh_cluster_nodes_listview(s);
                    set_status(s, "원격 PC를 클러스터에 추가했습니다. 상태 연결 확인 중...".to_string());
                    spawn_refresh_cluster_statuses(s);
                }
                Err(e) => set_status(s, e),
            }
        }
        ID_CL_DISCOVER => {
            set_status(s, "LAN에서 실행 중인 WSL Manager 에이전트 검색 중 (UDP 19481)...".to_string());
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            std::thread::spawn(move || {
                let peers = discover_lan_peers();
                push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterPeersDiscovered(peers));
            });
        }
        ID_CL_REFRESH_ALL => {
            if s.cluster_nodes.is_empty() {
                set_status(s, "등록된 원격 PC가 없습니다. 다른 PC에서 [연결 코드 복사] 후 추가하세요.".to_string());
                return;
            }
            set_status(s, format!("클러스터 PC {}대 상태 일괄 조회 중...", s.cluster_nodes.len()));
            spawn_refresh_cluster_statuses(s);
        }
        ID_CL_DEL_NODE => {
            let idx = SendMessageW(s.cl_node_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
            if idx >= 0 && (idx as usize) < s.cluster_nodes.len() {
                let removed = s.cluster_nodes.remove(idx as usize);
                s.cluster_snapshots.remove(&removed.id);
                let _ = s.settings.save_cluster_nodes(s.cluster_nodes.clone());
                refresh_cluster_nodes_listview(s);
                set_status(s, format!("클러스터에서 '{}' PC를 제거했습니다.", removed.name));
            } else {
                set_status(s, "제거할 PC를 목록에서 선택하세요.".to_string());
            }
        }
        ID_CL_BCAST_CACHE => spawn_cluster_broadcast_wsl(s, "drop_cache_all", "전체 PC 캐시 정리"),
        ID_CL_BCAST_SHUTDOWN => {
            if s.cluster_nodes.is_empty() {
                set_status(s, "등록된 PC가 없습니다.".to_string());
                return;
            }
            if MessageBoxW(
                s.hwnd,
                to_wide(&format!("등록된 모든 PC({}대)의 WSL을 일괄 종료(--shutdown)하시겠습니까?", s.cluster_nodes.len())).as_ptr(),
                to_wide("전체 PC 일괄 WSL 종료").as_ptr(),
                MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
            ) != IDYES
            {
                return;
            }
            spawn_cluster_broadcast_wsl(s, "shutdown", "전체 PC WSL 종료");
        }
        ID_CL_WSL_START => spawn_cluster_single_wsl(s, "start"),
        ID_CL_WSL_STOP => spawn_cluster_single_wsl(s, "terminate"),
        ID_CL_WSL_CACHE => spawn_cluster_single_wsl(s, "drop_cache"),
        ID_CL_WSL_SHUTDOWN => spawn_cluster_single_wsl(s, "shutdown"),
        ID_CL_OPEN_SSH => open_cluster_node_ssh_sftp(s, false),
        ID_CL_OPEN_SFTP => open_cluster_node_ssh_sftp(s, true),
        ID_CL_DK_REFRESH => spawn_fetch_selected_cluster_docker(s),
        ID_CL_DK_START => spawn_cluster_docker_action(s, "start"),
        ID_CL_DK_STOP => spawn_cluster_docker_action(s, "stop"),
        ID_CL_DK_RESTART => spawn_cluster_docker_action(s, "restart"),
        ID_CL_CMD_RUN_ONE => spawn_cluster_exec(s, false),
        ID_CL_CMD_RUN_ALL => spawn_cluster_exec(s, true),
        ID_CL_WOL => {
            let Some(node) = selected_cluster_node(s) else {
                set_status(s, "WoL로 켤 원격 PC를 목록에서 선택하세요.".to_string());
                return;
            };
            match send_wol_magic_packet(&node.mac_address) {
                Ok(msg) => set_status(s, format!("[{}] {}", node.name, msg)),
                Err(e) => set_status(s, format!("[{}] WoL 실패: {} (온라인 상태에서 1회 새로고침하면 MAC이 자동 저장됩니다)", node.name, e)),
            }
        }
        ID_CL_LOCK_PC => {
            let Some(node) = selected_cluster_node(s) else {
                set_status(s, "화면을 잠글 원격 PC를 선택하세요.".to_string());
                return;
            };
            set_status(s, format!("[{}] 원격 PC 화면 잠금 요청 중...", node.name));
            let hwnd_val = s.hwnd as usize;
            let ev_q = s.events.clone();
            std::thread::spawn(move || {
                let msg = match send_node_power_action(&node, "lock") {
                    Ok(r) => format!("[{}] {}", node.name, r.message),
                    Err(e) => format!("[{}] 원격 잠금 실패: {}", node.name, e),
                };
                push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
            });
        }
        _ => {}
    }
}

unsafe fn update_cluster_agent_label(s: &AppState) {
    let running = s.cluster_agent.is_running();
    let port = s.settings.current().cluster_agent_port;
    let tok = s.cluster_agent.ensure_token();
    let tok_short = if tok.len() >= 8 { &tok[..8] } else { &tok };
    let lan = RemoteAccessService::detect_lan_ip();
    let txt = if running {
        format!(
            "● 에이전트 실행 중 ({} · {}:{} · 토큰 {}...)",
            local_hostname(),
            lan,
            port,
            tok_short
        )
    } else {
        format!(
            "○ 에이전트 중지됨 ({} · 포트 {} · [에이전트 시작] 클릭 시 원격 제어 허용)",
            local_hostname(),
            port
        )
    };
    SetWindowTextW(s.cl_lbl_agent_status, to_wide(&txt).as_ptr());
}

unsafe fn selected_cluster_node(s: &AppState) -> Option<ClusterNode> {
    let idx = SendMessageW(s.cl_node_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if idx >= 0 && (idx as usize) < s.cluster_nodes.len() {
        s.cluster_nodes.get(idx as usize).cloned()
    } else {
        None
    }
}

unsafe fn refresh_cluster_nodes_listview(s: &AppState) {
    SendMessageW(s.cl_node_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, n) in s.cluster_nodes.iter().enumerate() {
        let addr = format!("{}:{}", n.host, n.port);
        match s.cluster_snapshots.get(&n.id) {
            Some(Ok(snap)) => {
                let cpu = format!("{:.1}%", snap.cpu_percent);
                let ram = format!("{:.1}% ({:.1}/{:.0}G)", snap.ram_percent, snap.ram_used_gb, snap.ram_limit_gb);
                let disk = format!("{:.1}G / 여유 {:.0}G", snap.disk_vhdx_gb, snap.host_free_gb);
                let run_d: Vec<&str> = snap.distros.iter().filter(|d| d.is_running).map(|d| d.name.as_str()).collect();
                let wsl = if run_d.is_empty() {
                    format!("0/{} 중지", snap.distros.len())
                } else {
                    format!("{} ({}/{})", run_d.join(","), run_d.len(), snap.distros.len())
                };
                let dk = format!("{}/{}", snap.docker_running, snap.docker_total);
                lv_insert_row(s.cl_node_list, i as i32, &["● 온라인", &n.name, &addr, &cpu, &ram, &disk, &wsl, &dk]);
            }
            Some(Err(err)) => {
                lv_insert_row(s.cl_node_list, i as i32, &["○ 오프라인", &n.name, &addr, "-", "-", "-", err, "-"]);
            }
            None => {
                lv_insert_row(s.cl_node_list, i as i32, &["· 대기", &n.name, &addr, "-", "-", "-", "새로고침 필요", "-"]);
            }
        }
    }
}

unsafe fn sync_selected_cluster_node_distros(s: &AppState) {
    let target = selected_cluster_node(s).or_else(|| s.cluster_nodes.first().cloned());
    SendMessageW(s.cl_cmb_distro, CB_RESETCONTENT, 0, 0);
    if let Some(node) = target {
        if let Some(Ok(snap)) = s.cluster_snapshots.get(&node.id) {
            for d in &snap.distros {
                SendMessageW(s.cl_cmb_distro, CB_ADDSTRING, 0, to_wide(&d.name).as_ptr() as LPARAM);
            }
            if !snap.distros.is_empty() {
                SendMessageW(s.cl_cmb_distro, CB_SETCURSEL, 0, 0);
            }
        }
    }
}

unsafe fn refresh_cluster_docker_listview(s: &AppState) {
    SendMessageW(s.cl_dk_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, c) in s.cluster_remote_docker.iter().enumerate() {
        let st = if c.is_running { "● Up" } else { "○ Stop" };
        lv_insert_row(s.cl_dk_list, i as i32, &[st, &c.name, &c.ports, &c.image]);
    }
}

fn spawn_refresh_cluster_statuses(s: &AppState) {
    let nodes = s.cluster_nodes.clone();
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let mut handles = Vec::new();
        for n in nodes {
            handles.push(std::thread::spawn(move || {
                let id = n.id.clone();
                let res = fetch_node_status(&n);
                (id, res)
            }));
        }
        let mut results = Vec::new();
        for h in handles {
            if let Ok(item) = h.join() {
                results.push(item);
            }
        }
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterStatusesLoaded(results));
    });
}

unsafe fn spawn_fetch_selected_cluster_docker(s: &mut AppState) {
    let Some(node) = selected_cluster_node(s) else {
        set_status(s, "원격 Docker를 조회할 PC를 목록에서 선택하세요.".to_string());
        return;
    };
    sync_selected_cluster_node_distros(s);
    let distro = get_combo_selected_text(s.cl_cmb_distro);
    set_status(s, format!("[{}] 원격 Docker 목록 조회 중...", node.name));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let res = fetch_node_docker(&node, &distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterDockerLoaded(node.name, res));
    });
}

unsafe fn spawn_cluster_single_wsl(s: &mut AppState, action: &'static str) {
    let Some(node) = selected_cluster_node(s) else {
        set_status(s, "제어할 원격 PC를 목록에서 선택하세요.".to_string());
        return;
    };
    let distro = get_combo_selected_text(s.cl_cmb_distro);
    if action != "shutdown" && distro.is_empty() {
        set_status(s, "원격 PC의 대상 배포판을 선택하세요 (먼저 새로고침 필요).".to_string());
        return;
    }
    set_status(s, format!("[{}] 원격 WSL '{}' 요청 전송 중...", node.name, action));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let all_nodes = s.cluster_nodes.clone();
    std::thread::spawn(move || {
        let msg = match send_node_wsl_action(&node, action, &distro) {
            Ok(r) => format!("[{}] {}", node.name, r.message),
            Err(e) => format!("[{}] 오류: {}", node.name, e),
        };
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterOutput(msg.clone(), msg));
        let mut results = Vec::new();
        for n in all_nodes {
            let id = n.id.clone();
            results.push((id, fetch_node_status(&n)));
        }
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterStatusesLoaded(results));
    });
}

unsafe fn spawn_cluster_broadcast_wsl(s: &mut AppState, action: &'static str, label: &'static str) {
    if s.cluster_nodes.is_empty() {
        set_status(s, "등록된 PC가 없습니다.".to_string());
        return;
    }
    let nodes = s.cluster_nodes.clone();
    set_status(s, format!("{} 실행 중 ({}대)...", label, nodes.len()));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let mut lines = vec![format!("=== {} 결과 ===", label)];
        for n in &nodes {
            match send_node_wsl_action(n, action, "") {
                Ok(r) => lines.push(format!("[{}] {}", n.name, r.message)),
                Err(e) => lines.push(format!("[{}] 실패: {}", n.name, e)),
            }
        }
        push_ui_event(
            hwnd_val,
            &ev_q,
            UiEvent::ClusterOutput(format!("{} 완료", label), lines.join("\r\n")),
        );
        let mut results = Vec::new();
        for n in nodes {
            let id = n.id.clone();
            results.push((id, fetch_node_status(&n)));
        }
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterStatusesLoaded(results));
    });
}

unsafe fn spawn_cluster_docker_action(s: &mut AppState, action: &'static str) {
    let Some(node) = selected_cluster_node(s) else {
        set_status(s, "대상 원격 PC를 선택하세요.".to_string());
        return;
    };
    let idx = SendMessageW(s.cl_dk_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if idx < 0 || (idx as usize) >= s.cluster_remote_docker.len() {
        set_status(s, "제어할 원격 컨테이너를 선택하세요.".to_string());
        return;
    }
    let container = s.cluster_remote_docker[idx as usize].clone();
    let distro = get_combo_selected_text(s.cl_cmb_distro);
    set_status(s, format!("[{}] 컨테이너 '{}' {} 요청 중...", node.name, container.name, action));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let msg = match send_node_docker_action(&node, &distro, &container, action) {
            Ok(r) => format!("[{}] {}", node.name, r.message),
            Err(e) => format!("[{}] 실패: {}", node.name, e),
        };
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        let list = fetch_node_docker(&node, &distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::ClusterDockerLoaded(node.name, list));
    });
}

unsafe fn open_cluster_node_ssh_sftp(s: &mut AppState, is_sftp: bool) {
    let Some(node) = selected_cluster_node(s) else {
        set_status(s, "접속할 원격 PC를 선택하세요.".to_string());
        return;
    };
    let (ssh_port, ssh_user) = match s.cluster_snapshots.get(&node.id) {
        Some(Ok(snap)) => (
            if snap.ssh_port > 0 { snap.ssh_port } else { 2222 },
            if snap.ssh_user.is_empty() { "ubuntu".to_string() } else { snap.ssh_user.clone() },
        ),
        _ => (2222, "ubuntu".to_string()),
    };
    let profile = SshProfile {
        id: node.id,
        name: node.name.clone(),
        group: "Cluster".to_string(),
        host: node.host.clone(),
        port: ssh_port,
        username: ssh_user.clone(),
        key_path: String::new(),
        initial_path: String::new(),
    };
    if is_sftp {
        open_sftp_client(&profile);
        set_status(s, format!("[{}] 원격 SFTP 열기: {}@{}:{}", node.name, ssh_user, node.host, ssh_port));
    } else {
        open_ssh_client(&profile);
        set_status(s, format!("[{}] 원격 SSH 열기: {}@{}:{}", node.name, ssh_user, node.host, ssh_port));
    }
}

unsafe fn spawn_cluster_exec(s: &mut AppState, broadcast_all: bool) {
    let cmd = get_edit_text(s.cl_txt_cmd).trim().to_string();
    if cmd.is_empty() {
        set_status(s, "실행할 명령을 입력하세요.".to_string());
        return;
    }
    let targets: Vec<ClusterNode> = if broadcast_all {
        s.cluster_nodes.clone()
    } else {
        match selected_cluster_node(s) {
            Some(n) => vec![n],
            None => {
                set_status(s, "명령을 실행할 원격 PC를 선택하세요.".to_string());
                return;
            }
        }
    };
    if targets.is_empty() {
        set_status(s, "등록된 PC가 없습니다.".to_string());
        return;
    }
    let distro = if broadcast_all {
        String::new()
    } else {
        get_combo_selected_text(s.cl_cmb_distro)
    };
    set_status(s, format!("원격 명령 실행 중 ({}대): {}", targets.len(), cmd));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let mut sections = Vec::new();
        for n in targets {
            match send_node_exec(&n, &distro, &cmd, false) {
                Ok(r) => sections.push(format!("=== {} ({}) ===\r\n{}", n.name, n.host, r.output)),
                Err(e) => sections.push(format!("=== {} ({}) ===\r\n오류: {}", n.name, n.host, e)),
            }
        }
        push_ui_event(
            hwnd_val,
            &ev_q,
            UiEvent::ClusterOutput("원격 명령 실행 완료".to_string(), sections.join("\r\n\r\n")),
        );
    });
}

fn spawn_refresh_ports_and_services(s: &AppState) {
    let distro = unsafe { get_combo_selected_text(s.ps_cmb_distro) };
    let target = if !distro.is_empty() {
        distro
    } else {
        s.distros
            .iter()
            .find(|d| d.is_running() && d.is_default)
            .or_else(|| s.distros.iter().find(|d| d.is_running()))
            .or_else(|| s.distros.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    if target.is_empty() {
        return;
    }
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let ports = list_listening_ports(&target);
        push_ui_event(hwnd_val, &ev_q, UiEvent::PortsLoaded(ports));
        let svcs = list_systemd_services(&target);
        push_ui_event(hwnd_val, &ev_q, UiEvent::ServicesLoaded(svcs));
    });
}

unsafe fn refresh_ports_listview(s: &AppState) {
    SendMessageW(s.ps_port_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, p) in s.listening_ports.iter().enumerate() {
        let pid_str = if p.pid > 0 { p.pid.to_string() } else { "-".to_string() };
        lv_insert_row(
            s.ps_port_list,
            i as i32,
            &[
                &p.protocol,
                &p.port.to_string(),
                &p.bind_addr,
                &p.process_name,
                &pid_str,
                &p.detail,
            ],
        );
    }
}

unsafe fn selected_listening_port(s: &AppState) -> Option<ListeningPortInfo> {
    let idx = SendMessageW(s.ps_port_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if idx >= 0 && (idx as usize) < s.listening_ports.len() {
        s.listening_ports.get(idx as usize).cloned()
    } else {
        None
    }
}

unsafe fn spawn_kill_selected_port(s: &mut AppState, force: bool) {
    let Some(p) = selected_listening_port(s) else {
        set_status(s, "종료할 포트 프로세스를 목록에서 선택하세요.".to_string());
        return;
    };
    if p.pid == 0 {
        set_status(s, "선택한 포트의 PID를 확인할 수 없습니다 (root/커널 소켓일 수 있음).".to_string());
        return;
    }
    let distro = get_combo_selected_text(s.ps_cmb_distro);
    let prompt = format!(
        "포트 {} 점유 프로세스 '{}' (PID {})을(를) {}하시겠습니까?",
        p.port,
        p.process_name,
        p.pid,
        if force { "강제 종료(SIGKILL -9)" } else { "종료(SIGTERM)" }
    );
    if MessageBoxW(
        s.hwnd,
        to_wide(&prompt).as_ptr(),
        to_wide("프로세스 종료 확인").as_ptr(),
        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
    ) != IDYES
    {
        return;
    }
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let (_, msg) = kill_wsl_process(&distro, p.pid, force);
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        std::thread::sleep(std::time::Duration::from_millis(350));
        let ports = list_listening_ports(&distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::PortsLoaded(ports));
    });
}

unsafe fn refresh_services_listview(s: &mut AppState) {
    let only_imp = SendMessageW(s.ps_chk_important, BM_GETCHECK, 0, 0) != 0;
    SendMessageW(s.ps_svc_list, LVM_DELETEALLITEMS, 0, 0);
    s.systemd_visible_indices.clear();

    let mut row = 0i32;
    for (idx, svc) in s.systemd_services.iter().enumerate() {
        if only_imp && svc.active_state != "active" && !is_important_service(&svc.unit) {
            continue;
        }
        s.systemd_visible_indices.push(idx);
        let act_label = if svc.active_state == "active" {
            "● active".to_string()
        } else if svc.active_state == "failed" {
            "× failed".to_string()
        } else {
            format!("○ {}", svc.active_state)
        };
        lv_insert_row(
            s.ps_svc_list,
            row,
            &[&svc.unit, &act_label, &svc.sub_state, &svc.load_state, &svc.description],
        );
        row += 1;
    }
}

unsafe fn selected_systemd_service(s: &AppState) -> Option<SystemdServiceInfo> {
    let row = SendMessageW(s.ps_svc_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if row >= 0 && (row as usize) < s.systemd_visible_indices.len() {
        let real = s.systemd_visible_indices[row as usize];
        s.systemd_services.get(real).cloned()
    } else {
        None
    }
}

unsafe fn spawn_systemd_action(s: &mut AppState, action: &'static str) {
    let Some(svc) = selected_systemd_service(s) else {
        set_status(s, "제어할 systemd 서비스를 목록에서 선택하세요.".to_string());
        return;
    };
    let distro = get_combo_selected_text(s.ps_cmb_distro);
    set_status(s, format!("서비스 '{}' {} 실행 중...", svc.unit, action));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let (_, msg) = systemd_service_action(&distro, &svc.unit, action);
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        let svcs = list_systemd_services(&distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::ServicesLoaded(svcs));
        let ports = list_listening_ports(&distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::PortsLoaded(ports));
    });
}

unsafe fn refresh_provision_listview(s: &AppState) {
    // Preserve existing check states when updating status text
    let mut prev_checks = vec![false; STACK_CATALOG.len()];
    let cur_cnt = SendMessageW(s.pv_list, LVM_GETITEMCOUNT, 0, 0) as usize;
    if cur_cnt == STACK_CATALOG.len() {
        for i in 0..STACK_CATALOG.len() {
            prev_checks[i] = lv_is_checked(s.pv_list, i as i32);
        }
    }

    SendMessageW(s.pv_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, item) in STACK_CATALOG.iter().enumerate() {
        let st = s
            .stack_statuses
            .get(item.id)
            .map(String::as_str)
            .unwrap_or("미확인");
        lv_insert_row(s.pv_list, i as i32, &[item.name, item.category, st, item.description]);
        if prev_checks[i] {
            lv_set_checked(s.pv_list, i as i32, true);
        }
    }
}

fn spawn_check_stacks(s: &AppState) {
    let distro = unsafe { get_combo_selected_text(s.pv_cmb_distro) };
    let target = if !distro.is_empty() {
        distro
    } else {
        s.distros
            .iter()
            .find(|d| d.is_default)
            .or_else(|| s.distros.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    if target.is_empty() {
        return;
    }
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    std::thread::spawn(move || {
        let map = check_installed_stacks(&target);
        push_ui_event(hwnd_val, &ev_q, UiEvent::StacksChecked(map));
    });
}

fn spawn_refresh_remote_status(s: &AppState) {
    let distro = unsafe { get_combo_selected_text(s.rem_cmb_distro) };
    let target = if !distro.is_empty() {
        distro
    } else {
        let saved = s.settings.current().ssh_host_distro;
        if !saved.is_empty() {
            saved
        } else {
            s.distros
                .iter()
                .find(|d| d.is_default)
                .or_else(|| s.distros.first())
                .map(|d| d.name.clone())
                .unwrap_or_default()
        }
    };
    let port: u16 = unsafe { get_edit_text(s.rem_txt_port) }
        .trim()
        .parse()
        .unwrap_or_else(|_| s.settings.current().ssh_host_port);

    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let rem = s.remote_access.clone();
    std::thread::spawn(move || {
        let st = rem.inspect_status(&target, port);
        push_ui_event(hwnd_val, &ev_q, UiEvent::RemoteStatusLoaded(st));
    });
}

unsafe fn refresh_ssh_profiles_listview(s: &AppState) {
    SendMessageW(s.rem_cli_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, p) in s.ssh_profiles.iter().enumerate() {
        lv_insert_row(
            s.rem_cli_list,
            i as i32,
            &[
                &p.name,
                &p.group,
                &p.host,
                &p.port.to_string(),
                &p.username,
                if p.key_path.is_empty() { "(비밀번호 / 기본키)" } else { &p.key_path },
            ],
        );
    }
}

unsafe fn selected_ssh_profile(s: &AppState) -> Option<SshProfile> {
    let idx = SendMessageW(s.rem_cli_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if idx >= 0 && (idx as usize) < s.ssh_profiles.len() {
        s.ssh_profiles.get(idx as usize).cloned()
    } else {
        None
    }
}

fn spawn_load_wsl_conf(s: &AppState) {
    let distro = unsafe { get_combo_selected_text(s.tl_cmb_distro) };
    let target = if !distro.is_empty() {
        distro
    } else {
        s.distros
            .iter()
            .find(|d| d.is_default)
            .or_else(|| s.distros.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };
    if target.is_empty() {
        return;
    }
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let content = cli.load_etc_wsl_conf(&target);
        push_ui_event(hwnd_val, &ev_q, UiEvent::WslConfLoaded(content));
    });
}

unsafe fn spawn_run_tool_cmd(s: &mut AppState, cmd: String, as_root: bool) {
    let distro = get_combo_selected_text(s.tl_cmb_distro);
    if distro.is_empty() || cmd.is_empty() {
        set_status(s, "대상 배포판과 실행할 명령을 입력하세요.".to_string());
        return;
    }
    set_status(s, format!("'{}' 명령 실행 중: {}", distro, cmd));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let (ok, out) = cli.run_distro_command(&distro, &cmd, as_root);
        let st = if ok {
            format!("명령 실행 완료 ({})", distro)
        } else {
            format!("명령 실행 오류 종료 ({})", distro)
        };
        push_ui_event(hwnd_val, &ev_q, UiEvent::ToolOutput(st, out));
    });
}

unsafe fn spawn_docker_stack_action(s: &mut AppState, action: &'static str) {
    let Some(sel) = selected_docker_container(s) else {
        set_status(s, "먼저 Docker Compose 프로젝트에 속한 컨테이너를 선택하세요.".to_string());
        return;
    };
    if sel.project.is_empty() || sel.project == "-" {
        set_status(s, format!("'{}' 컨테이너는 Docker Compose 프로젝트에 속해 있지 않습니다.", sel.name));
        return;
    }
    let distro = get_combo_selected_text(s.dk_cmb_distro);
    if distro.is_empty() {
        return;
    }
    let project = sel.project.clone();
    let ids: Vec<String> = s
        .docker_containers
        .iter()
        .filter(|c| c.project.eq_ignore_ascii_case(&project))
        .map(|c| c.id.clone())
        .collect();
    let rt = sel.runtime.clone();
    let use_root = sel.use_root;

    set_status(s, format!("Compose 스택 '{}' ({}개) {} 실행 중...", project, ids.len(), action));
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let (_, msg) = cli.docker_compose_action(&distro, &rt, use_root, &project, &ids, action);
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        let res = cli.get_docker_containers(&distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::DockerLoaded(res));
    });
}

fn spawn_refresh_docker(s: &mut AppState) {
    let distro = unsafe { get_combo_selected_text(s.dk_cmb_distro) };
    let target = if !distro.is_empty() {
        distro
    } else {
        s.distros
            .iter()
            .find(|d| d.is_running() && d.is_default)
            .or_else(|| s.distros.iter().find(|d| d.is_running()))
            .or_else(|| s.distros.first())
            .map(|d| d.name.clone())
            .unwrap_or_default()
    };

    if target.is_empty() {
        unsafe {
            SetWindowTextW(s.dk_lbl_summary, to_wide("실행 중인 WSL 배포판이 없습니다.").as_ptr());
        }
        return;
    }

    unsafe {
        SetWindowTextW(
            s.dk_lbl_summary,
            to_wide(&format!("'{}' Docker 서비스 조회 중...", target)).as_ptr(),
        );
    }

    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let res = cli.get_docker_containers(&target);
        push_ui_event(hwnd_val, &ev_q, UiEvent::DockerLoaded(res));
    });
}

fn spawn_docker_action(s: &mut AppState, container: DockerContainer, action: &'static str) {
    let distro = unsafe { get_combo_selected_text(s.dk_cmb_distro) };
    if distro.is_empty() {
        return;
    }
    unsafe {
        set_status(s, format!("컨테이너 '{}' {} 실행 중...", container.name, action));
    }
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let (_, msg) = cli.docker_container_action(
            &distro,
            &container.runtime,
            container.use_root,
            action,
            &container.id,
            &container.name,
        );
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        let res = cli.get_docker_containers(&distro);
        push_ui_event(hwnd_val, &ev_q, UiEvent::DockerLoaded(res));
    });
}

unsafe fn selected_docker_container(s: &AppState) -> Option<DockerContainer> {
    let row = SendMessageW(s.dk_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if row >= 0 && (row as usize) < s.docker_visible_indices.len() {
        let real_idx = s.docker_visible_indices[row as usize];
        s.docker_containers.get(real_idx).cloned()
    } else {
        None
    }
}

unsafe fn refresh_docker_listview(s: &mut AppState) {
    let only_running = SendMessageW(s.dk_chk_only_running, BM_GETCHECK, 0, 0) != 0;
    SendMessageW(s.dk_list, LVM_DELETEALLITEMS, 0, 0);
    s.docker_visible_indices.clear();

    let mut row = 0i32;
    for (idx, c) in s.docker_containers.iter().enumerate() {
        if only_running && !c.is_running() {
            continue;
        }
        s.docker_visible_indices.push(idx);
        let state_txt = if c.is_running() {
            "● Running".to_string()
        } else {
            format!("○ {}", c.state)
        };
        lv_insert_row(
            s.dk_list,
            row,
            &[
                &state_txt,
                &c.name,
                &c.project,
                &c.image,
                &c.ports_display,
                &c.stats_text,
                &c.status,
            ],
        );
        row += 1;
    }
}

fn spawn_distro_action(s: &AppState, name: String, kind: u8) {
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let cli = s.wsl_cli.clone();
    std::thread::spawn(move || {
        let (_, msg) = match kind {
            0 => cli.start_background(&name),
            1 => cli.terminate_distro(&name),
            _ => cli.drop_cache(&name),
        };
        push_ui_event(hwnd_val, &ev_q, UiEvent::Status(msg));
        if kind != 2 {
            let list = cli.get_distros(true);
            push_ui_event(hwnd_val, &ev_q, UiEvent::DistrosLoaded(list));
        }
    });
}

fn spawn_refresh_proxies(s: &AppState) {
    let hwnd_val = s.hwnd as usize;
    let ev_q = s.events.clone();
    let pf = s.port_forward.clone();
    std::thread::spawn(move || {
        let list = pf.get_active_windows_proxies();
        push_ui_event(hwnd_val, &ev_q, UiEvent::ProxiesLoaded(list));
    });
}

unsafe fn show_and_activate(s: &mut AppState) {
    ShowWindow(s.hwnd, SW_SHOW);
    ShowWindow(s.hwnd, SW_RESTORE);
    SetForegroundWindow(s.hwnd);
    s.monitor.set_dashboard_active(s.active_page == 0);
}

unsafe fn hide_to_tray(s: &mut AppState) {
    ShowWindow(s.hwnd, SW_HIDE);
    s.monitor.set_dashboard_active(false);
    let _ = K32EmptyWorkingSet(GetCurrentProcess());
}

unsafe fn set_status(s: &mut AppState, msg: String) {
    s.status_text = msg;
    let mut rc: RECT = std::mem::zeroed();
    GetClientRect(s.hwnd, &mut rc);
    let sb = RECT { left: 0, top: rc.bottom - STATUSBAR_H, right: rc.right, bottom: rc.bottom };
    InvalidateRect(s.hwnd, &sb, 0);
}

unsafe fn selected_distro(s: &AppState) -> Option<WslDistro> {
    let idx = SendMessageW(s.dash_list, LVM_GETNEXTITEM, usize::MAX, LVNI_SELECTED as LPARAM);
    if idx >= 0 && (idx as usize) < s.distros.len() {
        Some(s.distros[idx as usize].clone())
    } else {
        None
    }
}

fn update_disk_summary(s: &mut AppState) {
    let total_bytes: u64 = s.distros.iter().map(|d| d.vhdx_size_bytes).sum();
    s.total_disk_text = format!("{:.1} GB", total_bytes as f64 / (1024.0 * 1024.0 * 1024.0));

    let root = s
        .distros
        .iter()
        .find_map(|d| {
            let drv = d.drive_label();
            if drv.is_empty() { None } else { Some(format!("{}\\", drv)) }
        })
        .unwrap_or_else(|| "C:\\".to_string());

    if let Some((free, _)) = get_drive_free_and_total(&root) {
        let drv_short = root.trim_end_matches('\\');
        s.host_free_text = format!("({} 여유 {:.0} GB)", drv_short, free as f64 / (1024.0 * 1024.0 * 1024.0));
    } else {
        s.host_free_text.clear();
    }
}

unsafe fn refresh_distro_controls(s: &AppState) {
    // 1. Dashboard ListView
    SendMessageW(s.dash_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, d) in s.distros.iter().enumerate() {
        let state_txt = if d.is_running() { "● Running" } else { "○ Stopped" };
        let name_txt = if d.is_default {
            format!("{} (기본)", d.name)
        } else {
            d.name.clone()
        };
        lv_insert_row(
            s.dash_list,
            i as i32,
            &[
                state_txt,
                &name_txt,
                &d.wsl_version.to_string(),
                &d.internal_ip,
                &d.disk_cell_text(),
            ],
        );
    }

    // 2. Combos (PortForward + Backup + Docker + Remote + Tools + PortSvc + Provision)
    let cur_settings = s.settings.current();
    for &cmb in &[
        s.pf_cmb_autosync_distro,
        s.pf_cmb_distro,
        s.bk_cmb_exp_distro,
        s.dk_cmb_distro,
        s.rem_cmb_distro,
        s.tl_cmb_distro,
        s.ps_cmb_distro,
        s.pv_cmb_distro,
    ] {
        let prev = get_combo_selected_text(cmb);
        SendMessageW(cmb, CB_RESETCONTENT, 0, 0);
        let mut sel = 0usize;
        for (i, d) in s.distros.iter().enumerate() {
            SendMessageW(cmb, CB_ADDSTRING, 0, to_wide(&d.name).as_ptr() as LPARAM);
            if !prev.is_empty() && d.name.eq_ignore_ascii_case(&prev) {
                sel = i;
            } else if prev.is_empty() && cmb == s.pf_cmb_autosync_distro && d.name.eq_ignore_ascii_case(&cur_settings.auto_port_sync_distro) {
                sel = i;
            } else if prev.is_empty() && d.is_default {
                sel = i;
            }
        }
        if !s.distros.is_empty() {
            SendMessageW(cmb, CB_SETCURSEL, sel, 0);
        }
    }

    // 3. Settings AutoStart Distros ListView (with checkboxes)
    SendMessageW(s.set_distro_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, d) in s.distros.iter().enumerate() {
        lv_insert_row(s.set_distro_list, i as i32, &[&d.name, d.state.label()]);
        let checked = cur_settings
            .auto_start_distros
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&d.name));
        lv_set_checked(s.set_distro_list, i as i32, checked);
    }
}

unsafe fn refresh_manual_rules_listview(s: &AppState) {
    SendMessageW(s.pf_rules_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, r) in s.manual_rules.iter().enumerate() {
        lv_insert_row(
            s.pf_rules_list,
            i as i32,
            &[
                &r.protocol,
                &r.listen_address,
                &r.listen_port.to_string(),
                &r.distro_name,
                &r.connect_address,
                &r.connect_port.to_string(),
                if r.auto_sync_ip { "예" } else { "아니오" },
                if r.allow_firewall { "허용" } else { "안 함" },
            ],
        );
    }
}

unsafe fn refresh_active_proxies_listview(s: &AppState) {
    SendMessageW(s.pf_active_list, LVM_DELETEALLITEMS, 0, 0);
    for (i, p) in s.active_proxies.iter().enumerate() {
        lv_insert_row(
            s.pf_active_list,
            i as i32,
            &[
                &p.listen_address,
                &p.listen_port.to_string(),
                &p.connect_address,
                &p.connect_port.to_string(),
            ],
        );
    }
}

unsafe fn load_wslconfig_into_ui(s: &mut AppState) {
    let (model, raw) = s.wsl_config.load();
    s.is_syncing_cfg = true;
    SetWindowTextW(s.cfg_txt_memory, to_wide(&model.memory).as_ptr());
    SetWindowTextW(s.cfg_txt_procs, to_wide(&model.processors.to_string()).as_ptr());
    SetWindowTextW(s.cfg_txt_swap, to_wide(&model.swap).as_ptr());
    select_combo_by_value(s.cfg_cmb_reclaim, &model.auto_memory_reclaim, &["disabled", "gradual", "dropcache"]);
    select_combo_by_value(s.cfg_cmb_netmode, &model.networking_mode, &["nat", "mirrored"]);
    let crlf_raw = raw.replace("\r\n", "\n").replace('\n', "\r\n");
    SetWindowTextW(s.cfg_txt_raw, to_wide(&crlf_raw).as_ptr());
    s.is_syncing_cfg = false;
}

unsafe fn sync_cfg_gui_to_raw(s: &mut AppState) {
    if s.is_syncing_cfg {
        return;
    }
    s.is_syncing_cfg = true;
    let model = WslConfigModel {
        memory: get_edit_text(s.cfg_txt_memory),
        processors: get_edit_text(s.cfg_txt_procs).trim().parse().unwrap_or(1),
        swap: get_edit_text(s.cfg_txt_swap),
        auto_memory_reclaim: get_combo_selected_text(s.cfg_cmb_reclaim),
        networking_mode: get_combo_selected_text(s.cfg_cmb_netmode),
    };
    let existing = get_edit_text(s.cfg_txt_raw);
    let updated = WslConfigService::apply_model_to_raw(&existing, &model);
    SetWindowTextW(s.cfg_txt_raw, to_wide(&updated).as_ptr());
    s.is_syncing_cfg = false;
}

unsafe fn sync_cfg_raw_to_gui(s: &mut AppState) {
    if s.is_syncing_cfg {
        return;
    }
    s.is_syncing_cfg = true;
    let raw = get_edit_text(s.cfg_txt_raw);
    let parsed = WslConfigService::parse(&raw);
    SetWindowTextW(s.cfg_txt_memory, to_wide(&parsed.memory).as_ptr());
    SetWindowTextW(s.cfg_txt_procs, to_wide(&parsed.processors.to_string()).as_ptr());
    SetWindowTextW(s.cfg_txt_swap, to_wide(&parsed.swap).as_ptr());
    select_combo_by_value(s.cfg_cmb_reclaim, &parsed.auto_memory_reclaim, &["disabled", "gradual", "dropcache"]);
    select_combo_by_value(s.cfg_cmb_netmode, &parsed.networking_mode, &["nat", "mirrored"]);
    s.is_syncing_cfg = false;
}

unsafe fn load_settings_into_ui(s: &AppState) {
    let cur = s.settings.current();
    let reg_val = s.automation.get_run_at_startup_value();
    let startup = reg_val.is_some();
    let boot_min = match reg_val.as_deref() {
        Some(v) => v.to_ascii_lowercase().contains("--minimized"),
        None => cur.start_minimized_on_boot,
    };

    SendMessageW(s.set_chk_startup, BM_SETCHECK, if startup { 1 } else { 0 }, 0);
    SendMessageW(s.set_chk_boot_minimized, BM_SETCHECK, if boot_min { 1 } else { 0 }, 0);
    SendMessageW(s.set_chk_close_to_tray, BM_SETCHECK, if cur.minimize_to_tray_on_close { 1 } else { 0 }, 0);
    SendMessageW(s.set_chk_min_to_tray, BM_SETCHECK, if cur.minimize_to_tray_on_minimize { 1 } else { 0 }, 0);
    SendMessageW(s.set_chk_tray_notify, BM_SETCHECK, if cur.tray_notifications_enabled { 1 } else { 0 }, 0);
    update_startup_status_label(s);

    let theme_idx = match cur.theme_mode.to_ascii_lowercase().as_str() {
        "light" => 1,
        "dark" => 2,
        _ => 0,
    };
    SendMessageW(s.set_cmb_theme, CB_SETCURSEL, theme_idx, 0);
    SendMessageW(s.set_chk_autocache, BM_SETCHECK, if cur.auto_cache_cleanup_enabled { 1 } else { 0 }, 0);
    SetWindowTextW(s.set_txt_threshold, to_wide(&cur.memory_threshold_percent.to_string()).as_ptr());
    SetWindowTextW(s.set_txt_interval, to_wide(&cur.cleanup_interval_minutes.to_string()).as_ptr());

    SendMessageW(s.set_chk_keep_awake, BM_SETCHECK, if cur.keep_awake_enabled { 1 } else { 0 }, 0);
    SetWindowTextW(s.set_txt_low_disk, to_wide(&cur.low_disk_warn_gb.to_string()).as_ptr());
    SetWindowTextW(s.set_txt_webhook, to_wide(&cur.webhook_url).as_ptr());
    SendMessageW(s.set_chk_autobackup, BM_SETCHECK, if cur.auto_backup_enabled { 1 } else { 0 }, 0);
    SetWindowTextW(s.set_txt_ab_hours, to_wide(&cur.auto_backup_interval_hours.to_string()).as_ptr());
    SetWindowTextW(s.set_txt_ab_keep, to_wide(&cur.auto_backup_keep_count.to_string()).as_ptr());
    SetWindowTextW(s.set_txt_ab_dir, to_wide(&cur.auto_backup_dir).as_ptr());

    SendMessageW(s.set_log_list, LB_RESETCONTENT, 0, 0);
    for l in s.automation.logs_snapshot() {
        SendMessageW(s.set_log_list, LB_INSERTSTRING, usize::MAX, to_wide(&l).as_ptr() as LPARAM);
    }

    let count = SendMessageW(s.set_distro_list, LVM_GETITEMCOUNT, 0, 0) as usize;
    for i in 0..count.min(s.distros.len()) {
        let checked = cur
            .auto_start_distros
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&s.distros[i].name));
        lv_set_checked(s.set_distro_list, i as i32, checked);
    }
}

unsafe fn update_startup_status_label(s: &AppState) {
    let text = match s.automation.get_run_at_startup_value() {
        Some(v) => format!("시작프로그램 등록됨: {}", v),
        None => "시작프로그램 미등록 (Windows 시작 시 자동 실행 꺼짐)".to_string(),
    };
    SetWindowTextW(s.set_lbl_startup_status, to_wide(&text).as_ptr());
}

unsafe fn apply_startup_and_tray_settings(s: &mut AppState) {
    let mut cur = s.settings.current();
    cur.run_at_startup = SendMessageW(s.set_chk_startup, BM_GETCHECK, 0, 0) != 0;
    cur.start_minimized_on_boot = SendMessageW(s.set_chk_boot_minimized, BM_GETCHECK, 0, 0) != 0;
    cur.minimize_to_tray_on_close = SendMessageW(s.set_chk_close_to_tray, BM_GETCHECK, 0, 0) != 0;
    cur.minimize_to_tray_on_minimize = SendMessageW(s.set_chk_min_to_tray, BM_GETCHECK, 0, 0) != 0;
    cur.tray_notifications_enabled = SendMessageW(s.set_chk_tray_notify, BM_GETCHECK, 0, 0) != 0;

    let (reg_ok, reg_msg) = s
        .automation
        .set_run_at_startup(cur.run_at_startup, cur.start_minimized_on_boot);
    let _ = s.settings.save(cur);
    update_startup_status_label(s);
    set_status(
        s,
        if reg_ok {
            format!("시작/트레이 설정 적용됨 — {}", reg_msg)
        } else {
            format!("시작프로그램 적용 오류: {}", reg_msg)
        },
    );
}

unsafe fn save_settings_from_ui(s: &mut AppState) {
    let mut cur = s.settings.current();
    cur.run_at_startup = SendMessageW(s.set_chk_startup, BM_GETCHECK, 0, 0) != 0;
    cur.start_minimized_on_boot = SendMessageW(s.set_chk_boot_minimized, BM_GETCHECK, 0, 0) != 0;
    cur.minimize_to_tray_on_close = SendMessageW(s.set_chk_close_to_tray, BM_GETCHECK, 0, 0) != 0;
    cur.minimize_to_tray_on_minimize = SendMessageW(s.set_chk_min_to_tray, BM_GETCHECK, 0, 0) != 0;
    cur.tray_notifications_enabled = SendMessageW(s.set_chk_tray_notify, BM_GETCHECK, 0, 0) != 0;
    let theme_idx = SendMessageW(s.set_cmb_theme, CB_GETCURSEL, 0, 0);
    cur.theme_mode = match theme_idx {
        1 => "light".to_string(),
        2 => "dark".to_string(),
        _ => "system".to_string(),
    };
    let palette = ThemePalette::from_mode(&cur.theme_mode);
    apply_theme(s, palette);
    cur.auto_cache_cleanup_enabled = SendMessageW(s.set_chk_autocache, BM_GETCHECK, 0, 0) != 0;
    cur.memory_threshold_percent = get_edit_text(s.set_txt_threshold)
        .trim()
        .parse::<u32>()
        .unwrap_or(80)
        .clamp(30, 99);
    cur.cleanup_interval_minutes = get_edit_text(s.set_txt_interval)
        .trim()
        .parse::<u32>()
        .unwrap_or(30)
        .clamp(1, 1440);

    cur.keep_awake_enabled = SendMessageW(s.set_chk_keep_awake, BM_GETCHECK, 0, 0) != 0;
    set_keep_awake(cur.keep_awake_enabled);
    cur.low_disk_warn_gb = get_edit_text(s.set_txt_low_disk)
        .trim()
        .parse::<u32>()
        .unwrap_or(15)
        .clamp(0, 500);
    cur.webhook_url = get_edit_text(s.set_txt_webhook).trim().to_string();
    cur.auto_backup_enabled = SendMessageW(s.set_chk_autobackup, BM_GETCHECK, 0, 0) != 0;
    cur.auto_backup_interval_hours = get_edit_text(s.set_txt_ab_hours)
        .trim()
        .parse::<u32>()
        .unwrap_or(24)
        .clamp(1, 720);
    cur.auto_backup_keep_count = get_edit_text(s.set_txt_ab_keep)
        .trim()
        .parse::<u32>()
        .unwrap_or(3)
        .clamp(1, 30);
    cur.auto_backup_dir = get_edit_text(s.set_txt_ab_dir).trim().to_string();

    let count = SendMessageW(s.set_distro_list, LVM_GETITEMCOUNT, 0, 0) as usize;
    let mut selected = Vec::new();
    for i in 0..count.min(s.distros.len()) {
        if lv_is_checked(s.set_distro_list, i as i32) {
            selected.push(s.distros[i].name.clone());
        }
    }
    cur.auto_start_distros = selected;

    let (reg_ok, reg_msg) = s
        .automation
        .set_run_at_startup(cur.run_at_startup, cur.start_minimized_on_boot);
    match s.settings.save(cur) {
        Ok(()) => {
            update_startup_status_label(s);
            set_status(
                s,
                if reg_ok {
                    format!("설정을 저장했습니다. ({})", reg_msg)
                } else {
                    format!("설정은 저장했으나 시작프로그램 오류: {}", reg_msg)
                },
            );
        }
        Err(e) => set_status(s, format!("설정 저장 오류: {}", e)),
    }
}

// === System Tray ===
unsafe fn build_tray_nid(s: &AppState) -> NOTIFYICONDATAW {
    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = s.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY_CALLBACK;
    nid.hIcon = if s.is_any_wsl_running {
        s.icon_running
    } else {
        s.icon_stopped
    };

    let total_bytes: u64 = s.distros.iter().map(|d| d.vhdx_size_bytes).sum();
    let disk_str = if total_bytes > 0 {
        format!(" · 디스크 {}", format_bytes(total_bytes))
    } else {
        String::new()
    };
    let running_names: Vec<&str> = s
        .distros
        .iter()
        .filter(|d| d.is_running())
        .map(|d| d.name.as_str())
        .collect();
    let tip = if !running_names.is_empty() {
        let summary = if running_names.len() == 1 {
            running_names[0].to_string()
        } else {
            format!("{} 외 {}개", running_names[0], running_names.len() - 1)
        };
        format!("WSL Manager — 실행 중 ({}){}", summary, disk_str)
    } else if s.is_any_wsl_running {
        format!("WSL Manager — WSL2 실행 중{}", disk_str)
    } else {
        format!("WSL Manager — 실행 중인 WSL 없음{}", disk_str)
    };

    let tip_w = to_wide(&tip);
    let max_len = nid.szTip.len() - 1;
    let copy_len = (tip_w.len() - 1).min(max_len);
    nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
    nid.szTip[copy_len] = 0;
    nid
}

unsafe fn add_tray_icon(s: &AppState) {
    let nid = build_tray_nid(s);
    Shell_NotifyIconW(NIM_ADD, &nid);
}

unsafe fn update_tray_icon(s: &AppState) {
    let nid = build_tray_nid(s);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

unsafe fn remove_tray_icon(s: &AppState) {
    let nid = build_tray_nid(s);
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

unsafe fn show_tray_notification(s: &AppState, title: &str, body: &str) {
    if !s.settings.current().tray_notifications_enabled {
        return;
    }
    let mut nid = build_tray_nid(s);
    nid.uFlags |= NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;

    let title_w = to_wide(title);
    let max_t = nid.szInfoTitle.len() - 1;
    let copy_t = (title_w.len() - 1).min(max_t);
    nid.szInfoTitle[..copy_t].copy_from_slice(&title_w[..copy_t]);
    nid.szInfoTitle[copy_t] = 0;

    let body_w = to_wide(body);
    let max_b = nid.szInfo.len() - 1;
    let copy_b = (body_w.len() - 1).min(max_b);
    nid.szInfo[..copy_b].copy_from_slice(&body_w[..copy_b]);
    nid.szInfo[copy_b] = 0;

    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

unsafe fn apply_theme(s: &mut AppState, palette: ThemePalette) {
    s.theme = palette;
    apply_dark_titlebar(s.hwnd, palette.dark);

    if !s.brush_bg.is_null() { DeleteObject(s.brush_bg); }
    if !s.brush_sidebar.is_null() { DeleteObject(s.brush_sidebar); }
    if !s.brush_card.is_null() { DeleteObject(s.brush_card); }
    s.brush_bg = CreateSolidBrush(palette.bg);
    s.brush_sidebar = CreateSolidBrush(palette.sidebar);
    s.brush_card = CreateSolidBrush(palette.card);

    for &lv in &[
        s.dash_list,
        s.pf_rules_list,
        s.pf_active_list,
        s.set_distro_list,
        s.dk_list,
        s.rem_cli_list,
        s.ps_port_list,
        s.ps_svc_list,
        s.pv_list,
        s.cl_node_list,
        s.cl_dk_list,
    ] {
        if !lv.is_null() {
            SendMessageW(lv, LVM_SETBKCOLOR, 0, palette.card as LPARAM);
            SendMessageW(lv, LVM_SETTEXTBKCOLOR, 0, palette.card as LPARAM);
            SendMessageW(lv, LVM_SETTEXTCOLOR, 0, palette.text as LPARAM);
            InvalidateRect(lv, null(), 1);
        }
    }

    InvalidateRect(s.hwnd, null(), 1);
}

unsafe fn show_tray_context_menu(s: &mut AppState) {
    spawn_refresh_distros(s);
    s.tray_menu_distros = s.distros.iter().map(|d| d.name.clone()).collect();
    s.tray_menu_docker = s.docker_containers.iter().filter(|c| c.is_running()).cloned().collect();

    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }

    if s.distros.is_empty() {
        AppendMenuW(menu, MF_STRING | MF_GRAYED | MF_DISABLED, 0, to_wide("(설치된 WSL 배포판 없음)").as_ptr());
    } else {
        for (i, d) in s.distros.iter().enumerate() {
            let sub = CreatePopupMenu();
            let base = ID_TRAY_DISTRO_BASE + i * 6;
            AppendMenuW(sub, MF_STRING, base, to_wide("터미널 열기").as_ptr());
            let start_flags = if d.is_running() { MF_STRING | MF_GRAYED } else { MF_STRING };
            AppendMenuW(sub, start_flags, base + 1, to_wide("백그라운드 시작").as_ptr());
            let term_flags = if d.is_running() { MF_STRING } else { MF_STRING | MF_GRAYED };
            AppendMenuW(sub, term_flags, base + 2, to_wide("강제 종료 (wsl --terminate)").as_ptr());
            AppendMenuW(sub, MF_SEPARATOR, 0, null());
            AppendMenuW(sub, MF_STRING, base + 3, to_wide("탐색기 열기 (\\\\wsl.localhost)").as_ptr());
            AppendMenuW(sub, MF_STRING, base + 4, to_wide("VS Code로 열기").as_ptr());
            let ip_flags = if d.is_running() && d.internal_ip != "-" { MF_STRING } else { MF_STRING | MF_GRAYED };
            AppendMenuW(sub, ip_flags, base + 5, to_wide(&format!("내부 IP 복사 ({})", d.internal_ip)).as_ptr());

            AppendMenuW(menu, MF_POPUP, sub as usize, to_wide(&d.tray_display_name()).as_ptr());
        }
    }

    if !s.tray_menu_docker.is_empty() {
        AppendMenuW(menu, MF_SEPARATOR, 0, null());
        let docker_sub = CreatePopupMenu();
        for (i, c) in s.tray_menu_docker.iter().enumerate() {
            let label = if let Some(port) = c.primary_host_port {
                format!("{}  (localhost:{} 열기)", c.name, port)
            } else {
                format!("{}  (로그 보기)", c.name)
            };
            AppendMenuW(docker_sub, MF_STRING, ID_TRAY_DOCKER_BASE + i, to_wide(&label).as_ptr());
        }
        let header = format!("Docker 실행 중 ({}개)", s.tray_menu_docker.len());
        AppendMenuW(menu, MF_POPUP, docker_sub as usize, to_wide(&header).as_ptr());
    }

    AppendMenuW(menu, MF_SEPARATOR, 0, null());
    AppendMenuW(menu, MF_STRING, ID_TRAY_SHUTDOWN_ALL, to_wide("전체 WSL 종료 (wsl --shutdown)").as_ptr());
    AppendMenuW(menu, MF_STRING, ID_TRAY_DROPCACHE_ALL, to_wide("페이지 캐시 즉시 정리").as_ptr());
    AppendMenuW(menu, MF_SEPARATOR, 0, null());
    AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, to_wide("대시보드 열기").as_ptr());
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, to_wide("프로그램 종료").as_ptr());

    let mut pt: POINT = std::mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(s.hwnd);
    TrackPopupMenu(menu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, s.hwnd, null());
    PostMessageW(s.hwnd, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

// === Win32 Control Helpers ===
unsafe fn lv_add_col(lv: HWND, idx: i32, text: &str, width: i32) {
    let mut w = to_wide(text);
    let col = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH | LVCF_FMT,
        fmt: LVCFMT_LEFT,
        cx: width,
        pszText: w.as_mut_ptr(),
        ..std::mem::zeroed()
    };
    SendMessageW(lv, LVM_INSERTCOLUMNW, idx as WPARAM, &col as *const LVCOLUMNW as LPARAM);
}

unsafe fn lv_insert_row(lv: HWND, row: i32, cols: &[&str]) {
    if cols.is_empty() {
        return;
    }
    let mut first = to_wide(cols[0]);
    let item = LVITEMW {
        mask: LVIF_TEXT,
        iItem: row,
        iSubItem: 0,
        pszText: first.as_mut_ptr(),
        ..std::mem::zeroed()
    };
    SendMessageW(lv, LVM_INSERTITEMW, 0, &item as *const LVITEMW as LPARAM);

    for (c, &text) in cols.iter().enumerate().skip(1) {
        let mut tw = to_wide(text);
        let sub = LVITEMW {
            mask: LVIF_TEXT,
            iItem: row,
            iSubItem: c as i32,
            pszText: tw.as_mut_ptr(),
            ..std::mem::zeroed()
        };
        SendMessageW(lv, LVM_SETITEMTEXTW, row as WPARAM, &sub as *const LVITEMW as LPARAM);
    }
}

unsafe fn lv_set_checked(lv: HWND, row: i32, checked: bool) {
    let state_val = if checked { 2u32 << 12 } else { 1u32 << 12 };
    let item = LVITEMW {
        stateMask: 0xF000,
        state: state_val,
        ..std::mem::zeroed()
    };
    SendMessageW(lv, LVM_SETITEMSTATE, row as WPARAM, &item as *const LVITEMW as LPARAM);
}

unsafe fn lv_is_checked(lv: HWND, row: i32) -> bool {
    let st = SendMessageW(lv, LVM_GETITEMSTATE, row as WPARAM, 0xF000);
    ((st >> 12) & 0xF) == 2
}

unsafe fn get_edit_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    from_wide_slice(&buf)
}

unsafe fn get_combo_selected_text(cmb: HWND) -> String {
    let idx = SendMessageW(cmb, CB_GETCURSEL, 0, 0);
    if idx < 0 {
        return String::new();
    }
    let len = SendMessageW(cmb, windows_sys::Win32::UI::WindowsAndMessaging::CB_GETLBTEXTLEN, idx as WPARAM, 0);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    SendMessageW(
        cmb,
        windows_sys::Win32::UI::WindowsAndMessaging::CB_GETLBTEXT,
        idx as WPARAM,
        buf.as_mut_ptr() as LPARAM,
    );
    from_wide_slice(&buf)
}

unsafe fn select_combo_by_value(cmb: HWND, val: &str, options: &[&str]) {
    let idx = options
        .iter()
        .position(|o| o.eq_ignore_ascii_case(val.trim()))
        .unwrap_or(0);
    SendMessageW(cmb, CB_SETCURSEL, idx, 0);
}

pub fn register_activate_message() -> u32 {
    unsafe { RegisterWindowMessageW(to_wide("WSLManager_Rust_ActivateWindow").as_ptr()) }
}
