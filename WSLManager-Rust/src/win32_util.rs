use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND, MAX_PATH, SYSTEMTIME};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
};
use windows_sys::Win32::System::SystemInformation::{
    GetLocalTime, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
    OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, SHBrowseForFolderW,
    SHGetPathFromIDListW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, HICON, LR_DEFAULTCOLOR, SW_SHOWNORMAL,
};

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn from_wide_slice(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

pub fn now_hms() -> String {
    unsafe {
        let mut st: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut st);
        format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
    }
}

pub fn apply_square_corners(hwnd: HWND) {
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: i32 = 1;
    unsafe {
        let pref = DWMWCP_DONOTROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &pref as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

pub fn apply_dark_titlebar(hwnd: HWND, dark: bool) {
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    unsafe {
        let val: i32 = if dark { 1 } else { 0 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &val as *const i32 as *const _,
            std::mem::size_of::<i32>() as u32,
        );
    }
}

pub fn is_windows_dark_mode() -> bool {
    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let val_name = to_wide("AppsUseLightTheme");
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return false;
        }
        let mut reg_type = 0u32;
        let mut data: u32 = 1;
        let mut data_len = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut reg_type,
            &mut data as *mut u32 as *mut u8,
            &mut data_len,
        ) == ERROR_SUCCESS
            && reg_type == REG_DWORD;
        RegCloseKey(hkey);
        ok && data == 0
    }
}

pub fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    const CF_UNICODETEXT: u32 = 13;
    let wide = to_wide(text);
    let byte_len = wide.len() * 2;
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return false;
        }
        EmptyClipboard();
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if hmem.is_null() {
            CloseClipboard();
            return false;
        }
        let ptr = GlobalLock(hmem) as *mut u16;
        if !ptr.is_null() {
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, hmem);
        }
        CloseClipboard();
        true
    }
}

pub fn get_clipboard_text(hwnd: HWND) -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        let result = if !handle.is_null() {
            let ptr = GlobalLock(handle) as *const u16;
            if !ptr.is_null() {
                let mut len = 0usize;
                while len < 65536 && *ptr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let s = String::from_utf16_lossy(slice);
                GlobalUnlock(handle);
                Some(s)
            } else {
                None
            }
        } else {
            None
        };
        CloseClipboard();
        result
    }
}

/// Parses a standard Windows .ico binary (with PNG or BMP entries) and creates an HICON of desired size.
pub fn load_hicon_from_ico_bytes(ico_bytes: &[u8], desired_size: i32) -> HICON {
    if ico_bytes.len() < 6 {
        return null_mut();
    }
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    if count == 0 || ico_bytes.len() < 6 + count * 16 {
        return null_mut();
    }

    let mut best_offset = 0usize;
    let mut best_size = 0usize;
    let mut best_diff = i32::MAX;

    for i in 0..count {
        let entry = &ico_bytes[6 + i * 16..6 + (i + 1) * 16];
        let w = if entry[0] == 0 { 256 } else { entry[0] as i32 };
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_offset =
            u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;

        if image_offset + bytes_in_res <= ico_bytes.len() {
            let diff = (w - desired_size).abs();
            if diff < best_diff {
                best_diff = diff;
                best_offset = image_offset;
                best_size = bytes_in_res;
            }
        }
    }

    if best_size == 0 {
        return null_mut();
    }

    unsafe {
        CreateIconFromResourceEx(
            ico_bytes[best_offset..].as_ptr(),
            best_size as u32,
            1, // TRUE = icon
            0x0003_0000,
            desired_size,
            desired_size,
            LR_DEFAULTCOLOR,
        )
    }
}

pub fn total_physical_memory_mb() -> f64 {
    unsafe {
        let mut ms: MEMORYSTATUSEX = std::mem::zeroed();
        ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut ms) != 0 && ms.ullTotalPhys > 0 {
            return ms.ullTotalPhys as f64 / (1024.0 * 1024.0);
        }
    }
    16384.0
}

pub fn logical_cpu_count() -> u32 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4)
        .max(1)
}

pub fn get_drive_free_and_total(root_path: &str) -> Option<(u64, u64)> {
    let w = to_wide(root_path);
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    unsafe {
        if GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut free_avail,
            &mut total_bytes,
            &mut total_free,
        ) != 0
        {
            return Some((free_avail, total_bytes));
        }
    }
    None
}

pub fn parse_size_to_mb(size_text: &str) -> Option<f64> {
    let s = size_text.trim();
    if s.is_empty() {
        return None;
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].trim().parse().ok()?;
    if num <= 0.0 {
        return None;
    }
    let unit = s[split_idx..].trim().to_ascii_uppercase();
    match unit.as_str() {
        "TB" | "T" => Some(num * 1024.0 * 1024.0),
        "GB" | "G" => Some(num * 1024.0),
        "MB" | "M" | "" => Some(num),
        "KB" | "K" => Some(num / 1024.0),
        "B" => Some(num / (1024.0 * 1024.0)),
        _ => None,
    }
}

pub fn save_tar_dialog(owner: HWND, default_name: &str) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let init = to_wide(default_name);
    let copy_len = init.len().min(buf.len() - 1);
    buf[..copy_len].copy_from_slice(&init[..copy_len]);

    let filter = to_wide("TAR 아카이브 (*.tar)\0*.tar\0모든 파일 (*.*)\0*.*\0");
    let title = to_wide("WSL 백업 파일(.tar) 저장 위치 선택");
    let def_ext = to_wide("tar");

    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.lpstrDefExt = def_ext.as_ptr();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;

        if GetSaveFileNameW(&mut ofn) != 0 {
            return Some(from_wide_slice(&buf));
        }
    }
    None
}

pub fn open_tar_dialog(owner: HWND) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let filter = to_wide("TAR 아카이브 (*.tar)\0*.tar\0모든 파일 (*.*)\0*.*\0");
    let title = to_wide("복원할 WSL 백업 파일(.tar) 선택");

    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

        if GetOpenFileNameW(&mut ofn) != 0 {
            return Some(from_wide_slice(&buf));
        }
    }
    None
}

pub fn open_any_file_dialog(owner: HWND, title_str: &str, filter_str: &str) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let filter = to_wide(filter_str);
    let title = to_wide(title_str);

    unsafe {
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = owner;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

        if GetOpenFileNameW(&mut ofn) != 0 {
            return Some(from_wide_slice(&buf));
        }
    }
    None
}

pub fn browse_folder_dialog(owner: HWND, title_str: &str) -> Option<String> {
    let title = to_wide(title_str);
    let mut display = vec![0u16; MAX_PATH as usize];
    unsafe {
        let mut bi: BROWSEINFOW = std::mem::zeroed();
        bi.hwndOwner = owner;
        bi.pszDisplayName = display.as_mut_ptr();
        bi.lpszTitle = title.as_ptr();
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        bi.lpfn = None;
        bi.pidlRoot = null_mut();

        let pidl = SHBrowseForFolderW(&mut bi);
        if !pidl.is_null() {
            let mut path_buf = vec![0u16; MAX_PATH as usize * 2];
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) != 0;
            windows_sys::Win32::System::Com::CoTaskMemFree(pidl as *const _);
            if ok {
                return Some(from_wide_slice(&path_buf));
            }
        }
    }
    None
}

pub fn open_url_in_browser(url: &str) {
    let verb = to_wide("open");
    let target = to_wide(url);
    unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}
