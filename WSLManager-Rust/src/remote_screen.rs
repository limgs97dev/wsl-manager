use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr::{null, null_mut};

use jpeg_encoder::{ColorType, Encoder};
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateSolidBrush,
    DeleteDC, DeleteObject, DrawTextW, EndPaint, EnumDisplayMonitors, FillRect, GetDC, GetDIBits,
    ReleaseDC, SelectObject, SetBkMode, SetTextColor, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, DT_CENTER, DT_SINGLELINE, DT_VCENTER, HDC, HMONITOR, PAINTSTRUCT, SRCCOPY,
    TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEINPUT, VK_BACK, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_HOME,
    VK_INSERT, VK_LEFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SHIFT,
    VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetSystemMetrics, GetWindowLongPtrW, LoadCursorW, PostQuitMessage, RegisterClassW,
    SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TranslateMessage,
    BS_PUSHBUTTON, GWLP_USERDATA, IDC_ARROW, MSG, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SW_SHOW, WM_CLOSE, WM_COMMAND,
    WM_DESTROY, WM_PAINT, WM_SETFONT, WNDCLASSW, WS_CAPTION, WS_CHILD, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE,
};

use crate::remote_access::{quick_tailscale_ip, RemoteAccessService};
use crate::win32_util::{
    apply_dark_titlebar, apply_square_corners, copy_text_to_clipboard, get_clipboard_text,
    open_url_in_browser, to_wide,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteInputEvent {
    /// "move" | "mousedown" | "mouseup" | "click" | "dblclick" | "wheel" | "keydown" | "keyup" | "text" | "shortcut"
    pub kind: String,
    #[serde(default)]
    pub x: f64,
    #[serde(default)]
    pub y: f64,
    /// 0 = left, 1 = middle, 2 = right
    #[serde(default)]
    pub button: u8,
    #[serde(default)]
    pub delta_y: i32,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub text: String,
    /// Monitor selection: "0", "1", ..., or "ALL"
    #[serde(default)]
    pub monitor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorInfo {
    pub id: String,
    pub label: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

unsafe extern "system" fn enum_mon_proc(
    _hmon: HMONITOR,
    _hdc: HDC,
    lprect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    if !lprect.is_null() && lparam != 0 {
        let list = &mut *(lparam as *mut Vec<RECT>);
        list.push(*lprect);
    }
    1
}

pub fn list_monitors() -> Vec<MonitorInfo> {
    let mut rects: Vec<RECT> = Vec::new();
    unsafe {
        EnumDisplayMonitors(
            null_mut(),
            null(),
            Some(enum_mon_proc),
            &mut rects as *mut Vec<RECT> as LPARAM,
        );
    }
    let mut out = Vec::new();
    for (i, r) in rects.iter().enumerate() {
        let w = (r.right - r.left).max(1);
        let h = (r.bottom - r.top).max(1);
        let prim = if r.left == 0 && r.top == 0 { " (주)" } else { "" };
        out.push(MonitorInfo {
            id: i.to_string(),
            label: format!("모니터 {}{} ({}×{})", i + 1, prim, w, h),
            x: r.left,
            y: r.top,
            width: w,
            height: h,
        });
    }
    if out.len() > 1 {
        let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
        let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
        let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1);
        let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1);
        out.push(MonitorInfo {
            id: "ALL".to_string(),
            label: format!("전체 모니터 ({}×{})", vw, vh),
            x: vx,
            y: vy,
            width: vw,
            height: vh,
        });
    }
    out
}

fn resolve_monitor_rect(monitor_id: &str) -> (i32, i32, i32, i32) {
    let mons = list_monitors();
    if !monitor_id.is_empty() {
        if let Some(m) = mons.iter().find(|m| m.id.eq_ignore_ascii_case(monitor_id)) {
            return (m.x, m.y, m.width, m.height);
        }
    }
    if let Some(first) = mons.first() {
        return (first.x, first.y, first.width, first.height);
    }
    unsafe { (0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) }
}

pub fn get_system_clipboard_text() -> String {
    get_clipboard_text(null_mut()).unwrap_or_default()
}

pub fn set_system_clipboard_text(text: &str) -> bool {
    copy_text_to_clipboard(null_mut(), text)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailRemoteStatus {
    pub installed: bool,
    pub running: bool,
    pub exe_path: String,
    pub url: String,
}

pub fn capture_screen_jpeg(quality: u8, scale_pct: u8) -> Result<(u32, u32, Vec<u8>), String> {
    capture_screen_jpeg_for_monitor(quality, scale_pct, "")
}

/// Captures a specific monitor (or full virtual desktop when monitor_id == "ALL") via Win32 GDI BitBlt.
/// Zero persistent buffers — allocates per frame and releases immediately.
pub fn capture_screen_jpeg_for_monitor(
    quality: u8,
    scale_pct: u8,
    monitor_id: &str,
) -> Result<(u32, u32, Vec<u8>), String> {
    let q = quality.clamp(25, 92);
    let scale = scale_pct.clamp(30, 100);

    unsafe {
        let (src_x, src_y, src_w, src_h) = resolve_monitor_rect(monitor_id);
        if src_w <= 0 || src_h <= 0 {
            return Err("화면 해상도를 읽을 수 없습니다.".to_string());
        }

        let hdc_screen = GetDC(null_mut());
        if hdc_screen.is_null() {
            return Err("화면 DC를 열 수 없습니다.".to_string());
        }
        let hdc_mem = CreateCompatibleDC(hdc_screen);
        let hbmp = CreateCompatibleBitmap(hdc_screen, src_w, src_h);
        if hdc_mem.is_null() || hbmp.is_null() {
            if !hbmp.is_null() { DeleteObject(hbmp); }
            if !hdc_mem.is_null() { DeleteDC(hdc_mem); }
            ReleaseDC(null_mut(), hdc_screen);
            return Err("화면 비트맵 버퍼 생성 실패".to_string());
        }

        let old = SelectObject(hdc_mem, hbmp);
        let ok = BitBlt(hdc_mem, 0, 0, src_w, src_h, hdc_screen, src_x, src_y, SRCCOPY);

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: src_w,
            biHeight: -src_h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..std::mem::zeroed()
        };

        let mut bgra = vec![0u8; (src_w as usize) * (src_h as usize) * 4];
        let lines = if ok != 0 {
            GetDIBits(
                hdc_mem,
                hbmp,
                0,
                src_h as u32,
                bgra.as_mut_ptr() as *mut _,
                &mut bmi,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };

        SelectObject(hdc_mem, old);
        DeleteObject(hbmp);
        DeleteDC(hdc_mem);
        ReleaseDC(null_mut(), hdc_screen);

        if lines == 0 {
            return Err("화면 캡처 실패 (잠금 화면이거나 UAC 보안 데스크톱 상태일 수 있음)".to_string());
        }

        let sw = src_w as usize;
        let sh = src_h as usize;
        let (out_w, out_h, rgb_buf) = if scale < 100 {
            let dw = ((sw * scale as usize) / 100).max(160);
            let dh = ((sh * scale as usize) / 100).max(90);
            let mut rgb = Vec::with_capacity(dw * dh * 3);
            for dy in 0..dh {
                let sy = (dy * sh) / dh;
                let row_off = sy * sw;
                for dx in 0..dw {
                    let sx = (dx * sw) / dw;
                    let idx = (row_off + sx) * 4;
                    rgb.push(bgra[idx + 2]);
                    rgb.push(bgra[idx + 1]);
                    rgb.push(bgra[idx]);
                }
            }
            (dw as u16, dh as u16, rgb)
        } else {
            let mut rgb = Vec::with_capacity(sw * sh * 3);
            for px in bgra.chunks_exact(4) {
                rgb.push(px[2]);
                rgb.push(px[1]);
                rgb.push(px[0]);
            }
            (sw as u16, sh as u16, rgb)
        };

        let mut jpeg = Vec::with_capacity(64 * 1024);
        let encoder = Encoder::new(&mut jpeg, q);
        encoder
            .encode(&rgb_buf, out_w, out_h, ColorType::Rgb)
            .map_err(|e| format!("JPEG 인코딩 실패: {:?}", e))?;

        Ok((out_w as u32, out_h as u32, jpeg))
    }
}

pub fn inject_remote_input(ev: &RemoteInputEvent) -> Result<(), String> {
    let mon = ev.monitor.as_str();
    match ev.kind.as_str() {
        "move" => {
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, 0);
        }
        "mousedown" => {
            let flag = match ev.button {
                2 => MOUSEEVENTF_RIGHTDOWN,
                1 => MOUSEEVENTF_MIDDLEDOWN,
                _ => MOUSEEVENTF_LEFTDOWN,
            };
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | flag, 0);
        }
        "mouseup" => {
            let flag = match ev.button {
                2 => MOUSEEVENTF_RIGHTUP,
                1 => MOUSEEVENTF_MIDDLEUP,
                _ => MOUSEEVENTF_LEFTUP,
            };
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | flag, 0);
        }
        "click" => {
            let (down, up) = match ev.button {
                2 => (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP),
                1 => (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
                _ => (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
            };
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | down, 0);
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | up, 0);
        }
        "dblclick" => {
            for _ in 0..2 {
                send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTDOWN, 0);
                send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_LEFTUP, 0);
            }
        }
        "wheel" => {
            let delta = (-ev.delta_y).clamp(-600, 600);
            send_mouse_mon(ev.x, ev.y, mon, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_WHEEL, delta as u32);
        }
        "keydown" => {
            if let Some(vk) = map_browser_key_to_vk(&ev.key, &ev.code) {
                send_vk(vk, false);
            } else if ev.key.chars().count() == 1 {
                send_unicode_text(&ev.key);
            }
        }
        "keyup" => {
            if let Some(vk) = map_browser_key_to_vk(&ev.key, &ev.code) {
                send_vk(vk, true);
            }
        }
        "text" => {
            if !ev.text.is_empty() {
                send_unicode_text(&ev.text);
            }
        }
        "shortcut" => match ev.key.as_str() {
            "win" => {
                send_vk(VK_LWIN, false);
                send_vk(VK_LWIN, true);
            }
            "win+d" => send_combo(&[VK_LWIN, b'D' as u16]),
            "alt+tab" => send_combo(&[VK_MENU, VK_TAB]),
            "ctrl+c" => send_combo(&[VK_CONTROL, b'C' as u16]),
            "ctrl+v" => send_combo(&[VK_CONTROL, b'V' as u16]),
            "ctrl+a" => send_combo(&[VK_CONTROL, b'A' as u16]),
            "ctrl+z" => send_combo(&[VK_CONTROL, b'Z' as u16]),
            "taskmgr" => send_combo(&[VK_CONTROL, VK_SHIFT, VK_ESCAPE]),
            "enter" => send_combo(&[VK_RETURN]),
            "esc" => send_combo(&[VK_ESCAPE]),
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

fn send_mouse_mon(norm_x: f64, norm_y: f64, monitor_id: &str, flags: u32, mouse_data: u32) {
    let (mx, my, mw, mh) = resolve_monitor_rect(monitor_id);
    let vx = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
    let vy = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
    let vw = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) }.max(1) as f64;
    let vh = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) }.max(1) as f64;

    let abs_px = mx as f64 + norm_x.clamp(0.0, 1.0) * (mw.max(1) as f64);
    let abs_py = my as f64 + norm_y.clamp(0.0, 1.0) * (mh.max(1) as f64);
    let ax = (((abs_px - vx as f64) / vw).clamp(0.0, 1.0) * 65535.0).round() as i32;
    let ay = (((abs_py - vy as f64) / vh).clamp(0.0, 1.0) * 65535.0).round() as i32;

    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: ax,
                dy: ay,
                mouseData: mouse_data,
                dwFlags: flags | MOUSEEVENTF_VIRTUALDESK,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe {
        SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
    }
}

fn send_vk(vk: u16, key_up: bool) {
    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if key_up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    unsafe {
        SendInput(1, &input, std::mem::size_of::<INPUT>() as i32);
    }
}

fn send_combo(keys: &[u16]) {
    for &k in keys {
        send_vk(k, false);
    }
    for &k in keys.iter().rev() {
        send_vk(k, true);
    }
}

fn send_unicode_text(text: &str) {
    let mut inputs = Vec::new();
    for unit in text.encode_utf16() {
        if unit == b'\n' as u16 {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT { wVk: VK_RETURN, wScan: 0, dwFlags: 0, time: 0, dwExtraInfo: 0 },
                },
            });
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT { wVk: VK_RETURN, wScan: 0, dwFlags: KEYEVENTF_KEYUP, time: 0, dwExtraInfo: 0 },
                },
            });
            continue;
        }
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT { wVk: 0, wScan: unit, dwFlags: KEYEVENTF_UNICODE, time: 0, dwExtraInfo: 0 },
            },
        });
        inputs.push(INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: 0,
                    wScan: unit,
                    dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        });
    }
    if !inputs.is_empty() {
        unsafe {
            SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32);
        }
    }
}

fn map_browser_key_to_vk(key: &str, code: &str) -> Option<u16> {
    match key {
        "Enter" => return Some(VK_RETURN),
        "Backspace" => return Some(VK_BACK),
        "Tab" => return Some(VK_TAB),
        "Escape" => return Some(VK_ESCAPE),
        " " | "Spacebar" => return Some(VK_SPACE),
        "ArrowLeft" => return Some(VK_LEFT),
        "ArrowRight" => return Some(VK_RIGHT),
        "ArrowUp" => return Some(VK_UP),
        "ArrowDown" => return Some(VK_DOWN),
        "Home" => return Some(VK_HOME),
        "End" => return Some(VK_END),
        "PageUp" => return Some(VK_PRIOR),
        "PageDown" => return Some(VK_NEXT),
        "Insert" => return Some(VK_INSERT),
        "Delete" => return Some(VK_DELETE),
        "Control" => return Some(VK_CONTROL),
        "Shift" => return Some(VK_SHIFT),
        "Alt" => return Some(VK_MENU),
        "Meta" => return Some(VK_LWIN),
        _ => {}
    }
    if let Some(rest) = key.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u16>() {
            if (1..=12).contains(&n) {
                return Some(VK_F1 + n - 1);
            }
        }
    }
    if let Some(ch) = code.strip_prefix("Key") {
        if ch.len() == 1 {
            let b = ch.as_bytes()[0];
            if b.is_ascii_uppercase() {
                return Some(b as u16);
            }
        }
    }
    if let Some(ch) = code.strip_prefix("Digit") {
        if ch.len() == 1 {
            let b = ch.as_bytes()[0];
            if b.is_ascii_digit() {
                return Some(b as u16);
            }
        }
    }
    None
}

// ==================== TAILREMOTE HYBRID INTEGRATION ====================

pub fn inspect_tailremote() -> TailRemoteStatus {
    let exe_path = find_tailremote_exe().unwrap_or_default();
    let installed = !exe_path.is_empty();
    let running = is_process_running("tailremote.exe");
    let ts_ip = quick_tailscale_ip();
    let host = if !ts_ip.is_empty() {
        ts_ip
    } else {
        RemoteAccessService::detect_lan_ip()
    };
    let url = format!("https://{}:7443", host);
    TailRemoteStatus {
        installed,
        running,
        exe_path,
        url,
    }
}

pub fn launch_or_open_tailremote() -> (bool, String) {
    let st = inspect_tailremote();
    if st.running {
        open_url_in_browser(&st.url);
        return (true, format!("실행 중인 TailRemote 웹 화면을 열었습니다 ({})", st.url));
    }
    if st.installed {
        match Command::new(&st.exe_path).spawn() {
            Ok(_) => {
                return (
                    true,
                    format!("TailRemote를 실행했습니다! 잠시 후 {} 로 60~120 FPS 원격 접속이 가능합니다.", st.url),
                );
            }
            Err(e) => return (false, format!("TailRemote 실행 실패: {}", e)),
        }
    }
    open_url_in_browser("https://github.com/LewisOrton/tailremote/releases");
    (
        true,
        "TailRemote가 설치되어 있지 않아 공식 다운로드 페이지를 열었습니다. 설치 후 다시 누르면 자동 연동됩니다."
            .to_string(),
    )
}

fn find_tailremote_exe() -> Option<String> {
    let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    let candidates = [
        format!(r"{}\Programs\TailRemote\tailremote.exe", local_app),
        format!(r"{}\TailRemote\tailremote.exe", local_app),
        format!(r"{}\Downloads\tailremote.exe", profile),
        r"C:\Program Files\TailRemote\tailremote.exe".to_string(),
        r"C:\Program Files (x86)\TailRemote\tailremote.exe".to_string(),
    ];
    for c in candidates {
        if Path::new(&c).exists() {
            return Some(c);
        }
    }
    if let Ok(out) = Command::new("where.exe")
        .arg("tailremote.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let t = line.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn is_process_running(name: &str) -> bool {
    let Ok(out) = Command::new("tasklist.exe")
        .args(["/FI", &format!("IMAGENAME eq {}", name), "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .to_ascii_lowercase()
        .contains(&name.to_ascii_lowercase())
}

// ==================== NATIVE WIN32 QR CODE POPUP ====================

struct QrDlgState {
    owner: HWND,
    url: String,
    modules: Vec<bool>,
    dim: usize,
    dark: bool,
    font: *mut core::ffi::c_void,
}

const ID_QR_COPY: usize = 4001;
const ID_QR_OPEN: usize = 4002;
const ID_QR_CLOSE: usize = 4003;

pub unsafe fn show_qr_dialog(owner: HWND, url: &str, dark: bool) {
    let Ok(code) = QrCode::new(url.as_bytes()) else {
        return;
    };
    let dim = code.width();
    let mut modules = Vec::with_capacity(dim * dim);
    for y in 0..dim {
        for x in 0..dim {
            modules.push(code[(x, y)] == Color::Dark);
        }
    }

    let hinst = GetModuleHandleW(null());
    let cls_name = to_wide("WSLManager_QR_Dialog");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(qr_wnd_proc),
        hInstance: hinst,
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        lpszClassName: cls_name.as_ptr(),
        ..std::mem::zeroed()
    };
    RegisterClassW(&wc);

    let title = to_wide("모바일 / 웹 접속 QR 코드");
    let dlg_w = 370;
    let dlg_h = 465;
    let sx = (GetSystemMetrics(SM_CXSCREEN) - dlg_w) / 2;
    let sy = (GetSystemMetrics(SM_CYSCREEN) - dlg_h) / 2;

    let hwnd = CreateWindowExW(
        0,
        cls_name.as_ptr(),
        title.as_ptr(),
        WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
        sx,
        sy,
        dlg_w,
        dlg_h,
        owner,
        null_mut(),
        hinst,
        null(),
    );
    if hwnd.is_null() {
        return;
    }

    apply_square_corners(hwnd);
    apply_dark_titlebar(hwnd, dark);

    let face = to_wide("Malgun Gothic");
    let font = CreateFontW(-13, 0, 0, 0, 500, 0, 0, 0, 1, 0, 0, 5, 0, face.as_ptr());

    let btn_cls = to_wide("BUTTON");
    let mk = |txt: &str, id: usize, x: i32, w: i32| {
        let b = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide(txt).as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            x,
            382,
            w,
            30,
            hwnd,
            id as _,
            hinst,
            null(),
        );
        SendMessageW(b, WM_SETFONT, font as WPARAM, 1);
    };
    mk("링크 복사", ID_QR_COPY, 22, 100);
    mk("브라우저 열기", ID_QR_OPEN, 128, 112);
    mk("닫기", ID_QR_CLOSE, 246, 86);

    let state = Box::new(QrDlgState {
        owner,
        url: url.to_string(),
        modules,
        dim,
        dark,
        font,
    });
    let ptr = Box::into_raw(state);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, ptr as isize);

    EnableWindow(owner, 0);
    ShowWindow(hwnd, SW_SHOW);
    SetForegroundWindow(hwnd);

    let mut msg: MSG = std::mem::zeroed();
    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    EnableWindow(owner, 1);
    SetForegroundWindow(owner);
    let final_state = Box::from_raw(ptr);
    if !final_state.font.is_null() {
        DeleteObject(final_state.font);
    }
}

unsafe extern "system" fn qr_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QrDlgState;
    match msg {
        WM_PAINT if !ptr.is_null() => {
            let s = &*ptr;
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc: RECT = std::mem::zeroed();
            GetClientRect(hwnd, &mut rc);

            let bg_col = if s.dark { 0x0016_1819 } else { 0x00F5_F9FA };
            let txt_col = if s.dark { 0x00EA_F1F4 } else { 0x001C_1E1F };
            let bg_br = CreateSolidBrush(bg_col);
            FillRect(hdc, &rc, bg_br);
            DeleteObject(bg_br);

            // White quiet zone card for crisp camera scanning
            let card_size = 290;
            let card_x = (rc.right - card_size) / 2;
            let card_y = 20;
            let white_br = CreateSolidBrush(0x00FF_FFFF);
            let black_br = CreateSolidBrush(0x0000_0000);
            let card_rc = RECT {
                left: card_x,
                top: card_y,
                right: card_x + card_size,
                bottom: card_y + card_size,
            };
            FillRect(hdc, &card_rc, white_br);

            if s.dim > 0 {
                let quiet = 16;
                let cell = ((card_size - quiet * 2) / s.dim as i32).max(2);
                let qr_px = cell * s.dim as i32;
                let ox = card_x + (card_size - qr_px) / 2;
                let oy = card_y + (card_size - qr_px) / 2;
                for y in 0..s.dim {
                    for x in 0..s.dim {
                        if s.modules[y * s.dim + x] {
                            let r = RECT {
                                left: ox + (x as i32) * cell,
                                top: oy + (y as i32) * cell,
                                right: ox + ((x as i32) + 1) * cell,
                                bottom: oy + ((y as i32) + 1) * cell,
                            };
                            FillRect(hdc, &r, black_br);
                        }
                    }
                }
            }

            DeleteObject(white_br);
            DeleteObject(black_br);

            SetBkMode(hdc, TRANSPARENT as i32);
            SelectObject(hdc, s.font);
            SetTextColor(hdc, txt_col);
            let mut lbl_rc = RECT { left: 14, top: 320, right: rc.right - 14, bottom: 344 };
            let cap = to_wide("스마트폰 카메라로 스캔하면 웹 대시보드가 열립니다");
            DrawTextW(hdc, cap.as_ptr(), (cap.len() - 1) as i32, &mut lbl_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            let display_url = s.url.split('?').next().unwrap_or(&s.url);
            let mut url_rc = RECT { left: 14, top: 344, right: rc.right - 14, bottom: 370 };
            let uw = to_wide(display_url);
            DrawTextW(hdc, uw.as_ptr(), (uw.len() - 1) as i32, &mut url_rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            EndPaint(hwnd, &ps);
            0
        }
        WM_COMMAND if !ptr.is_null() => {
            let s = &*ptr;
            match wparam & 0xFFFF {
                ID_QR_COPY => {
                    copy_text_to_clipboard(s.owner, &s.url);
                }
                ID_QR_OPEN => {
                    open_url_in_browser(&s.url);
                }
                ID_QR_CLOSE => {
                    DestroyWindow(hwnd);
                }
                _ => {}
            }
            0
        }
        WM_CLOSE => {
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
