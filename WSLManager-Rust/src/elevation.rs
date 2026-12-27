use std::fs;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::win32_util::to_wide;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct ElevatedResult {
    pub success: bool,
    pub user_cancelled: bool,
    pub message: String,
}

pub fn is_administrator() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        ) != 0;
        CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn run_elevated_batch(commands: &[String]) -> ElevatedResult {
    let cmds: Vec<&String> = commands.iter().filter(|c| !c.trim().is_empty()).collect();
    if cmds.is_empty() {
        return ElevatedResult {
            success: true,
            user_cancelled: false,
            message: "실행할 명령이 없습니다.".to_string(),
        };
    }

    if is_administrator() {
        for cmd in cmds {
            let out = Command::new("cmd.exe")
                .args(["/c", cmd])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            match out {
                Ok(res) if res.status.success() => {}
                Ok(res) => {
                    let err = String::from_utf8_lossy(&res.stderr);
                    let std_o = String::from_utf8_lossy(&res.stdout);
                    let msg = if err.trim().is_empty() { std_o.trim() } else { err.trim() };
                    return ElevatedResult {
                        success: false,
                        user_cancelled: false,
                        message: format!("명령 실패: {}", msg),
                    };
                }
                Err(e) => {
                    return ElevatedResult {
                        success: false,
                        user_cancelled: false,
                        message: format!("실행 오류: {}", e),
                    };
                }
            }
        }
        return ElevatedResult {
            success: true,
            user_cancelled: false,
            message: "관리자 명령을 성공적으로 적용했습니다.".to_string(),
        };
    }

    let tmp_dir = std::env::temp_dir().join("WSLManager");
    let _ = fs::create_dir_all(&tmp_dir);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let script_path = tmp_dir.join(format!("elev_{:x}.cmd", stamp));
    let log_path = tmp_dir.join(format!("elev_{:x}.log", stamp));

    let mut script = String::from("@echo off\r\nchcp 65001 >nul\r\nset FINAL_EXIT=0\r\n");
    for cmd in cmds {
        script.push_str(&format!(
            "{} >> \"{}\" 2>&1\r\nif errorlevel 1 set FINAL_EXIT=1\r\n",
            cmd,
            log_path.to_string_lossy()
        ));
    }
    script.push_str("exit /b %FINAL_EXIT%\r\n");

    if let Err(e) = fs::write(&script_path, script.as_bytes()) {
        return ElevatedResult {
            success: false,
            user_cancelled: false,
            message: format!("임시 배치 파일 생성 실패: {}", e),
        };
    }

    let verb = to_wide("runas");
    let file = to_wide("cmd.exe");
    let params = to_wide(&format!("/c \"{}\"", script_path.to_string_lossy()));

    let result = unsafe {
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb.as_ptr();
        sei.lpFile = file.as_ptr();
        sei.lpParameters = params.as_ptr();
        sei.nShow = SW_HIDE;

        if ShellExecuteExW(&mut sei) == 0 {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                ElevatedResult {
                    success: false,
                    user_cancelled: true,
                    message: "사용자가 UAC 권한 상승을 취소했습니다.".to_string(),
                }
            } else {
                ElevatedResult {
                    success: false,
                    user_cancelled: false,
                    message: format!("UAC 권한 상승 실패 (오류 코드 {})", err),
                }
            }
        } else {
            let mut exit_code: u32 = 1;
            if !sei.hProcess.is_null() {
                WaitForSingleObject(sei.hProcess, INFINITE);
                GetExitCodeProcess(sei.hProcess, &mut exit_code);
                CloseHandle(sei.hProcess);
            }
            let log_text = fs::read_to_string(&log_path).unwrap_or_default();
            if exit_code == 0 {
                ElevatedResult {
                    success: true,
                    user_cancelled: false,
                    message: "관리자 권한으로 네트워크/방화벽 규칙을 적용했습니다.".to_string(),
                }
            } else {
                ElevatedResult {
                    success: false,
                    user_cancelled: false,
                    message: if log_text.trim().is_empty() {
                        format!("관리자 명령이 오류 코드 {}로 종료되었습니다.", exit_code)
                    } else {
                        log_text.trim().to_string()
                    },
                }
            }
        }
    };

    let _ = fs::remove_file(&script_path);
    let _ = fs::remove_file(&log_path);
    result
}
