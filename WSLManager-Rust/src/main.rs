#![windows_subsystem = "windows"]

mod automation;
mod cluster;
mod elevation;
mod models;
mod monitor;
mod port_forward;
mod power_tools;
mod remote_access;
mod remote_screen;
mod server_ops;
mod settings;
mod ui;
mod win32_util;
mod wsl_cli;
mod wsl_config;

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, HWND_BROADCAST};

use crate::win32_util::to_wide;

fn main() {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let _ = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32);
    }

    let activate_msg = ui::register_activate_message();
    let mutex_name = to_wide(r"Local\WSLManager_SingleInstance_Mutex");

    let mutex_handle = unsafe { CreateMutexW(null_mut(), 1, mutex_name.as_ptr()) };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        if activate_msg != 0 {
            unsafe {
                PostMessageW(HWND_BROADCAST, activate_msg, 0, 0);
            }
        }
        if !mutex_handle.is_null() {
            unsafe { CloseHandle(mutex_handle) };
        }
        unsafe { CoUninitialize() };
        return;
    }

    let start_minimized = std::env::args().any(|a| {
        a.eq_ignore_ascii_case("--minimized") || a.eq_ignore_ascii_case("-m")
    });

    ui::run_app(start_minimized, activate_msg);

    if !mutex_handle.is_null() {
        unsafe { CloseHandle(mutex_handle) };
    }
    unsafe { CoUninitialize() };
}
