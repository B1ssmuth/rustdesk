#![cfg_attr(windows, windows_subsystem = "console")]

#[cfg(windows)]
extern crate self as hbb_common;
#[cfg(windows)]
pub use anyhow;
#[cfg(windows)]
pub use log;

#[cfg(windows)]
#[allow(dead_code, unused_imports)]
#[path = "../../../src/server/terminal_helper.rs"]
mod terminal_helper;

#[cfg(windows)]
fn main() {
    use terminal_helper::{helper_exit_status, run_terminal_helper, startup_error};
    use winapi::um::libloaderapi::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};

    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        std::process::exit(helper_exit_status("helper_bootstrap", code));
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, station, sid] = args.as_slice() {
        if mode == "--provision-desktop" {
            if terminal_helper::provision_desktop(station, sid).is_err() {
                std::process::exit(1);
            }
            return;
        }
    }
    if args.len() != 7 {
        std::process::exit(helper_exit_status("helper_arguments", 0));
    }
    if let Err(error) = run_terminal_helper(&args) {
        let (stage, code) = startup_error(&error);
        std::process::exit(helper_exit_status(stage, code));
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("YesDeskTerminalHelper requires Windows");
    std::process::exit(1);
}
