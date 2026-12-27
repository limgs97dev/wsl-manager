use std::collections::HashSet;
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateFontW, CreateSolidBrush, DeleteObject, HBRUSH, HFONT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
    GetWindowLongPtrW, GetWindowRect, GetWindowTextLengthW, GetWindowTextW, PostMessageW,
    RegisterClassW, SendMessageW, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage,
    BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_PUSHBUTTON, CBS_DROPDOWNLIST,
    CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, ES_AUTOHSCROLL, GWLP_USERDATA,
    HICON, ICON_BIG, ICON_SMALL, MSG, SW_SHOW, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC,
    WM_DESTROY, WM_SETFONT, WM_SETICON, WNDCLASSW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use crate::models::OnlineWslDistro;
use crate::win32_util::{apply_dark_titlebar, apply_square_corners, browse_folder_dialog, to_wide};
use crate::wsl_cli::WslCliService;

const WM_DLG_ONLINE_LOADED: u32 = 0x8000 + 201;
const WM_DLG_INSTALL_DONE: u32 = 0x8000 + 202;

const ID_CMB_DISTRO: usize = 3001;
const ID_BTN_REFRESH: usize = 3002;
const ID_TXT_CUSTOM_NAME: usize = 3003;
const ID_TXT_LOCATION: usize = 3004;
const ID_BTN_BROWSE: usize = 3005;
const ID_CHK_OPEN_TERM: usize = 3006;
const ID_BTN_INSTALL: usize = 3007;
const ID_BTN_CANCEL: usize = 3008;

pub struct AddDistroResult {
    pub installed_name: String,
    pub launch_terminal: bool,
    pub message: String,
}

struct DialogState {
    wsl_cli: WslCliService,
    existing_names: HashSet<String>,
    online_distros: Arc<Mutex<Vec<OnlineWslDistro>>>,
    install_result: Arc<Mutex<Option<(bool, String, String)>>>,
    output: Option<AddDistroResult>,
    is_installing: bool,
    cmb_distro: HWND,
    txt_custom_name: HWND,
    txt_location: HWND,
    chk_open_term: HWND,
    lbl_status: HWND,
    btn_install: HWND,
    btn_refresh: HWND,
    btn_browse: HWND,
    bg_brush: HBRUSH,
    dark_mode: bool,
    font_normal: HFONT,
    font_bold: HFONT,
}

pub fn show_add_distro_dialog(
    owner: HWND,
    app_icon: HICON,
    dark_mode: bool,
    wsl_cli: WslCliService,
    existing_names: &[String],
) -> Option<AddDistroResult> {
    unsafe {
        let hinst = GetModuleHandleW(null());
        let class_name = to_wide("WSLManager_AddDistroDlg");
        let bg_brush = CreateSolidBrush(if dark_mode { 0x0024_1E1A } else { 0x00F6_F4F3 });

        let wc = WNDCLASSW {
            lpfnWndProc: Some(dlg_wnd_proc),
            hInstance: hinst,
            lpszClassName: class_name.as_ptr(),
            hbrBackground: bg_brush,
            ..std::mem::zeroed()
        };
        RegisterClassW(&wc);

        let dlg_w = 510;
        let dlg_h = 395;
        let mut x = 200;
        let mut y = 200;
        if !owner.is_null() {
            let mut rc = std::mem::zeroed();
            if GetWindowRect(owner, &mut rc) != 0 {
                x = rc.left + ((rc.right - rc.left) - dlg_w) / 2;
                y = rc.top + ((rc.bottom - rc.top) - dlg_h) / 2;
            }
        }

        let title = to_wide("WSL 배포판 추가");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            x,
            y,
            dlg_w,
            dlg_h,
            owner,
            null_mut(),
            hinst,
            null(),
        );
        if hwnd.is_null() {
            DeleteObject(bg_brush);
            return None;
        }

        apply_square_corners(hwnd);
        apply_dark_titlebar(hwnd, dark_mode);
        if !app_icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, app_icon as LPARAM);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, app_icon as LPARAM);
        }

        let font_face = to_wide("Malgun Gothic");
        let font_normal = CreateFontW(
            -13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr(),
        );
        let font_bold = CreateFontW(
            -14, 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, font_face.as_ptr(),
        );

        let static_cls = to_wide("STATIC");
        let btn_cls = to_wide("BUTTON");
        let edit_cls = to_wide("EDIT");
        let combo_cls = to_wide("COMBOBOX");

        let make_lbl = |text: &str, lx: i32, ly: i32, lw: i32, lh: i32, bold: bool| -> HWND {
            let w = to_wide(text);
            let h = CreateWindowExW(
                0,
                static_cls.as_ptr(),
                w.as_ptr(),
                WS_CHILD | WS_VISIBLE,
                lx, ly, lw, lh,
                hwnd,
                null_mut(),
                hinst,
                null(),
            );
            SendMessageW(h, WM_SETFONT, (if bold { font_bold } else { font_normal }) as WPARAM, 1);
            h
        };

        make_lbl("새 WSL 배포판 설치 (wsl --install)", 20, 14, 340, 22, true);
        make_lbl("설치할 배포판:", 20, 48, 200, 20, false);

        let btn_refresh = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide("목록 새로고침").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            370, 42, 105, 26,
            hwnd,
            ID_BTN_REFRESH as _,
            hinst,
            null(),
        );
        SendMessageW(btn_refresh, WM_SETFONT, font_normal as WPARAM, 1);

        let cmb_distro = CreateWindowExW(
            0,
            combo_cls.as_ptr(),
            null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
            20, 72, 455, 220,
            hwnd,
            ID_CMB_DISTRO as _,
            hinst,
            null(),
        );
        SendMessageW(cmb_distro, WM_SETFONT, font_normal as WPARAM, 1);

        make_lbl("사용자 지정 이름 (선택 · --name, 비워두면 기본 이름):", 20, 112, 455, 20, false);
        let txt_custom_name = CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            20, 134, 455, 26,
            hwnd,
            ID_TXT_CUSTOM_NAME as _,
            hinst,
            null(),
        );
        SendMessageW(txt_custom_name, WM_SETFONT, font_normal as WPARAM, 1);

        make_lbl("설치 폴더 (선택 · --location):", 20, 174, 455, 20, false);
        let txt_location = CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            20, 196, 360, 26,
            hwnd,
            ID_TXT_LOCATION as _,
            hinst,
            null(),
        );
        SendMessageW(txt_location, WM_SETFONT, font_normal as WPARAM, 1);

        let btn_browse = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide("폴더 선택").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            388, 196, 87, 26,
            hwnd,
            ID_BTN_BROWSE as _,
            hinst,
            null(),
        );
        SendMessageW(btn_browse, WM_SETFONT, font_normal as WPARAM, 1);

        let chk_open_term = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide("설치 완료 후 터미널 열기 (초기 계정 설정)").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            20, 236, 400, 24,
            hwnd,
            ID_CHK_OPEN_TERM as _,
            hinst,
            null(),
        );
        SendMessageW(chk_open_term, WM_SETFONT, font_normal as WPARAM, 1);
        SendMessageW(chk_open_term, BM_SETCHECK, 1, 0);

        let lbl_status = make_lbl("온라인 배포판 목록을 불러오는 중...", 20, 272, 455, 36, false);

        let btn_cancel = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide("닫기").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            285, 316, 90, 30,
            hwnd,
            ID_BTN_CANCEL as _,
            hinst,
            null(),
        );
        SendMessageW(btn_cancel, WM_SETFONT, font_normal as WPARAM, 1);

        let btn_install = CreateWindowExW(
            0,
            btn_cls.as_ptr(),
            to_wide("설치 시작").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            383, 316, 92, 30,
            hwnd,
            ID_BTN_INSTALL as _,
            hinst,
            null(),
        );
        SendMessageW(btn_install, WM_SETFONT, font_bold as WPARAM, 1);
        EnableWindow(btn_install, 0);

        let state = Box::new(DialogState {
            wsl_cli: wsl_cli.clone(),
            existing_names: existing_names
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            online_distros: Arc::new(Mutex::new(Vec::new())),
            install_result: Arc::new(Mutex::new(None)),
            output: None,
            is_installing: false,
            cmb_distro,
            txt_custom_name,
            txt_location,
            chk_open_term,
            lbl_status,
            btn_install,
            btn_refresh,
            btn_browse,
            bg_brush,
            dark_mode,
            font_normal,
            font_bold,
        });

        let state_ptr = Box::into_raw(state);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

        if !owner.is_null() {
            EnableWindow(owner, 0);
        }

        trigger_load_online(hwnd, &*state_ptr);
        ShowWindow(hwnd, SW_SHOW);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if msg.hwnd == hwnd || windows_sys::Win32::UI::WindowsAndMessaging::IsChild(hwnd, msg.hwnd) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            } else {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if windows_sys::Win32::UI::WindowsAndMessaging::IsWindow(hwnd) == 0 {
                break;
            }
        }

        if !owner.is_null() {
            EnableWindow(owner, 1);
            windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(owner);
        }

        let final_state = Box::from_raw(state_ptr);
        DeleteObject(final_state.font_normal);
        DeleteObject(final_state.font_bold);
        DeleteObject(final_state.bg_brush);
        final_state.output
    }
}

fn trigger_load_online(hwnd: HWND, state: &DialogState) {
    let hwnd_val = hwnd as usize;
    let cli = state.wsl_cli.clone();
    let list_arc = state.online_distros.clone();
    unsafe {
        SetWindowTextW(state.lbl_status, to_wide("온라인 배포판 목록을 불러오는 중...").as_ptr());
        EnableWindow(state.btn_install, 0);
        EnableWindow(state.btn_refresh, 0);
    }
    std::thread::spawn(move || {
        let list = cli.get_online_distros();
        *list_arc.lock().unwrap() = list;
        unsafe {
            PostMessageW(hwnd_val as HWND, WM_DLG_ONLINE_LOADED, 0, 0);
        }
    });
}

fn get_edit_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len + 1) as usize];
        GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        crate::win32_util::from_wide_slice(&buf)
    }
}

unsafe extern "system" fn dlg_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DialogState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let state = &mut *ptr;

    match msg {
        WM_CTLCOLORSTATIC => {
            windows_sys::Win32::Graphics::Gdi::SetBkMode(wparam as _, windows_sys::Win32::Graphics::Gdi::TRANSPARENT as i32);
            windows_sys::Win32::Graphics::Gdi::SetTextColor(
                wparam as _,
                if state.dark_mode { 0x00F1_F5F9 } else { 0x001E_293B },
            );
            return state.bg_brush as LRESULT;
        }
        WM_DLG_ONLINE_LOADED => {
            let list = state.online_distros.lock().unwrap().clone();
            SendMessageW(state.cmb_distro, CB_RESETCONTENT, 0, 0);
            let mut default_idx = 0usize;
            for (i, d) in list.iter().enumerate() {
                let w = to_wide(&d.display_name());
                SendMessageW(state.cmb_distro, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
                if d.name.eq_ignore_ascii_case("Ubuntu-24.04") {
                    default_idx = i;
                }
            }
            if !list.is_empty() {
                SendMessageW(state.cmb_distro, CB_SETCURSEL, default_idx, 0);
                SetWindowTextW(
                    state.lbl_status,
                    to_wide(&format!("설치 가능한 배포판 {}개를 불러왔습니다.", list.len())).as_ptr(),
                );
                EnableWindow(state.btn_install, 1);
            } else {
                SetWindowTextW(
                    state.lbl_status,
                    to_wide("온라인 배포판 목록을 가져오지 못했습니다. 네트워크를 확인하세요.").as_ptr(),
                );
            }
            EnableWindow(state.btn_refresh, 1);
            0
        }
        WM_DLG_INSTALL_DONE => {
            state.is_installing = false;
            EnableWindow(state.cmb_distro, 1);
            EnableWindow(state.txt_custom_name, 1);
            EnableWindow(state.txt_location, 1);
            EnableWindow(state.btn_browse, 1);
            EnableWindow(state.btn_refresh, 1);
            EnableWindow(state.btn_install, 1);

            if let Some((ok, installed_name, message)) = state.install_result.lock().unwrap().take() {
                if ok {
                    let launch = SendMessageW(state.chk_open_term, BM_GETCHECK, 0, 0) != 0;
                    state.output = Some(AddDistroResult {
                        installed_name,
                        launch_terminal: launch,
                        message,
                    });
                    DestroyWindow(hwnd);
                } else {
                    SetWindowTextW(state.lbl_status, to_wide(&message).as_ptr());
                }
            }
            0
        }
        WM_COMMAND => {
            let id = wparam & 0xFFFF;
            match id {
                ID_BTN_REFRESH if !state.is_installing => {
                    trigger_load_online(hwnd, state);
                }
                ID_BTN_BROWSE if !state.is_installing => {
                    if let Some(dir) = browse_folder_dialog(hwnd, "WSL 배포판 설치 폴더 선택") {
                        SetWindowTextW(state.txt_location, to_wide(&dir).as_ptr());
                    }
                }
                ID_BTN_CANCEL => {
                    if !state.is_installing {
                        DestroyWindow(hwnd);
                    }
                }
                ID_BTN_INSTALL if !state.is_installing => {
                    let idx = SendMessageW(state.cmb_distro, CB_GETCURSEL, 0, 0);
                    let list = state.online_distros.lock().unwrap();
                    if idx < 0 || (idx as usize) >= list.len() {
                        SetWindowTextW(state.lbl_status, to_wide("설치할 배포판을 선택하세요.").as_ptr());
                        return 0;
                    }
                    let selected_name = list[idx as usize].name.clone();
                    drop(list);

                    let custom_name = get_edit_text(state.txt_custom_name).trim().to_string();
                    let effective = if custom_name.is_empty() {
                        selected_name.clone()
                    } else {
                        custom_name.clone()
                    };

                    if state.existing_names.contains(&effective.to_ascii_lowercase()) {
                        SetWindowTextW(
                            state.lbl_status,
                            to_wide(&format!(
                                "이미 '{}' 배포판이 존재합니다. 사용자 지정 이름(--name)을 다르게 입력하세요.",
                                effective
                            ))
                            .as_ptr(),
                        );
                        return 0;
                    }

                    let loc = get_edit_text(state.txt_location).trim().to_string();
                    state.is_installing = true;
                    EnableWindow(state.cmb_distro, 0);
                    EnableWindow(state.txt_custom_name, 0);
                    EnableWindow(state.txt_location, 0);
                    EnableWindow(state.btn_browse, 0);
                    EnableWindow(state.btn_refresh, 0);
                    EnableWindow(state.btn_install, 0);
                    SetWindowTextW(
                        state.lbl_status,
                        to_wide(&format!("'{}' 다운로드 및 설치 중... 잠시만 기다려주세요.", effective)).as_ptr(),
                    );

                    let hwnd_val = hwnd as usize;
                    let cli = state.wsl_cli.clone();
                    let res_arc = state.install_result.clone();
                    std::thread::spawn(move || {
                        let cn = if custom_name.is_empty() { None } else { Some(custom_name.as_str()) };
                        let lc = if loc.is_empty() { None } else { Some(loc.as_str()) };
                        let res = cli.install_distro(&selected_name, cn, lc);
                        *res_arc.lock().unwrap() = Some(res);
                        PostMessageW(hwnd_val as HWND, WM_DLG_INSTALL_DONE, 0, 0);
                    });
                }
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            if !state.is_installing {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => 0,
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}
