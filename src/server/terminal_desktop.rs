//! An invisible per-terminal window station. Only the provisioning process
//! changes its own station. Shells always run in the operator's process.
#[cfg(yesdesk_standalone_helper)]
use super::{create_object_dacl, get_user_sid_from_token, startup_error, win32_io, UserToken};
use hbb_common::anyhow::{Context, Result};
#[cfg(yesdesk_standalone_helper)]
use hbb_common::anyhow::anyhow;
use std::io;
#[cfg(yesdesk_standalone_helper)]
use std::io::{Read, Write};
use winapi::{
    shared::{minwindef::HMODULE, ntdef::HANDLE},
    um::{
        libloaderapi::{FreeLibrary, GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
        winuser::{USEROBJECTFLAGS, UOI_FLAGS, UOI_NAME, WSF_VISIBLE},
    },
};

pub const DESKTOP: &str = "Terminal";

pub struct User32(HMODULE);
impl User32 {
    fn load() -> Result<Self> {
        let name: Vec<_> = "user32.dll".encode_utf16().chain(Some(0)).collect();
        let module = unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error()).context("desktop_user32");
        }
        Ok(Self(module))
    }
}
impl Drop for User32 {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0); }
    }
}

macro_rules! api {
    ($module:expr, $name:ident, $ty:ty) => {{
        let address = unsafe { GetProcAddress($module.0, concat!(stringify!($name), "\0").as_ptr().cast()) };
        if address.is_null() {
            return Err(io::Error::from_raw_os_error(127)).context("desktop_exports");
        }
        unsafe { std::mem::transmute::<_, $ty>(address) }
    }};
}

pub fn valid_station(station: &str) -> bool {
    station.strip_prefix("YESDesk-").is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn verify(station_name: &str) -> Result<User32> {
    use winapi::{shared::{minwindef::HWINSTA, windef::HDESK}, um::processthreadsapi::GetCurrentThreadId};
    let module = User32::load()?;
    let get_station = api!(module, GetProcessWindowStation, unsafe extern "system" fn() -> HWINSTA);
    let station = unsafe { get_station() };
    if station.is_null() {
        return Err(io::Error::last_os_error()).context("desktop_station");
    }
    let get_desktop = api!(module, GetThreadDesktop, unsafe extern "system" fn(u32) -> HDESK);
    let desktop = unsafe { get_desktop(GetCurrentThreadId()) };
    if desktop.is_null() {
        return Err(io::Error::last_os_error()).context("desktop_thread");
    }
    let info = api!(module, GetUserObjectInformationW,
        unsafe extern "system" fn(HANDLE, i32, *mut std::ffi::c_void, u32, *mut u32) -> i32);
    let mut flags: USEROBJECTFLAGS = unsafe { std::mem::zeroed() };
    let mut needed = 0;
    if unsafe { info(station.cast(), UOI_FLAGS as i32, (&mut flags as *mut USEROBJECTFLAGS).cast(),
                    std::mem::size_of_val(&flags) as u32, &mut needed) } == 0
    {
        return Err(io::Error::last_os_error()).context("desktop_flags");
    }
    if flags.dwFlags & WSF_VISIBLE != 0 {
        return Err(io::Error::from_raw_os_error(5)).context("desktop_visible");
    }
    for (object, expected) in [(station.cast(), station_name), (desktop.cast(), DESKTOP)] {
        let mut name = [0u16; 128];
        if unsafe { info(object, UOI_NAME as i32, name.as_mut_ptr().cast(), 256, &mut needed) } == 0 {
            return Err(io::Error::last_os_error()).context("desktop_name");
        }
        let length = name.iter().position(|&n| n == 0).unwrap_or(name.len());
        if !String::from_utf16_lossy(&name[..length]).eq_ignore_ascii_case(expected) {
            return Err(io::Error::from_raw_os_error(5)).context("desktop_name");
        }
    }
    Ok(module)
}

#[cfg(yesdesk_standalone_helper)]
pub fn provision(station: &str, sid: &str) -> Result<()> {
    let result = create(station, sid);
    let mut reply = io::stdout().lock();
    let (tag, code) = match &result {
        Ok(_) => (*b"WIN1", 0),
        Err(error) => {
            let (stage, code) = startup_error(error);
            (desktop_frame(stage), code)
        }
    };
    reply.write_all(&tag)?;
    reply.write_all(&code.to_le_bytes())?;
    reply.flush()?;
    // The launcher alone owns stdin. Its death or normal session teardown
    // releases the station. No shell is created by this process.
    let _user32 = result?;
    let mut byte = [0u8];
    let _ = io::stdin().read(&mut byte);
    Ok(())
}

#[cfg(yesdesk_standalone_helper)]
fn create(station: &str, sid: &str) -> Result<User32> {
    use winapi::{
        shared::{minwindef::{HLOCAL, HWINSTA}, windef::HDESK},
        um::{
            processthreadsapi::{GetCurrentProcess, OpenProcessToken},
            winbase::LocalFree,
            winnt::{READ_CONTROL, TOKEN_QUERY},
            winuser::*,
            minwinbase::SECURITY_ATTRIBUTES,
        },
    };
    if !valid_station(station) || sid.len() != 56 || !sid.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(anyhow!("desktop_provision_arguments"));
    }
    let operator: Vec<u8> = (0..sid.len()).step_by(2)
        .map(|i| u8::from_str_radix(&sid[i..i+2], 16)).collect::<std::result::Result<_, _>>()?;
    // A domain user SID is binary revision 1 with five subauthorities.
    if operator[..12] != [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]
        || !unsafe { windows::Win32::Security::IsValidSid(windows::Win32::Security::PSID(operator.as_ptr() as _)) }.as_bool()
    {
        return Err(anyhow!("desktop_provision_arguments"));
    }
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error()).context("desktop_provision_identity");
    }
    let owner = get_user_sid_from_token(UserToken::new(token as usize));
    unsafe { winapi::um::handleapi::CloseHandle(token); }
    // Only the service can provision station objects. This path has no shell
    // or operator impersonation capability, even if invoked independently.
    if owner.context("desktop_provision_identity")? != [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0] {
        return Err(io::Error::from_raw_os_error(5)).context("desktop_provision_identity");
    }
    struct Acl(*mut std::ffi::c_void);
    impl Drop for Acl {
        fn drop(&mut self) { unsafe { LocalFree(self.0 as HLOCAL); } }
    }
    fn security_attributes(acl: &Acl, descriptor: &mut windows::Win32::Security::SECURITY_DESCRIPTOR)
        -> Result<SECURITY_ATTRIBUTES>
    {
        use windows::Win32::Security::{InitializeSecurityDescriptor, SetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR};
        let raw = PSECURITY_DESCRIPTOR((descriptor as *mut _ as *mut std::ffi::c_void).cast());
        unsafe {
            InitializeSecurityDescriptor(raw, 1).map_err(win32_io)?;
            SetSecurityDescriptorDacl(raw, true, Some(acl.0.cast()), false).map_err(win32_io)?;
        }
        Ok(SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: raw.0.cast(),
            bInheritHandle: 0,
        })
    }

    let module = User32::load()?;
    let create_station = api!(module, CreateWindowStationW,
        unsafe extern "system" fn(*const u16, u32, u32, *mut SECURITY_ATTRIBUTES) -> HWINSTA);
    let select_station = api!(module, SetProcessWindowStation, unsafe extern "system" fn(HWINSTA) -> i32);
    let create_desktop = api!(module, CreateDesktopW,
        unsafe extern "system" fn(*const u16, *const u16, *mut std::ffi::c_void, u32, u32, *mut SECURITY_ATTRIBUTES) -> HDESK);
    // Exclude the interactive switching, screen reading, hooks and journaling rights.
    let station_acl = Acl(create_object_dacl(&operator,
        READ_CONTROL | WINSTA_READATTRIBUTES | WINSTA_ACCESSGLOBALATOMS | WINSTA_ENUMDESKTOPS | WINSTA_ENUMERATE,
        GENERIC_ALL_ACCESS).context("desktop_provision_acl")?);
    let mut descriptor = windows::Win32::Security::SECURITY_DESCRIPTOR::default();
    let mut attrs = security_attributes(&station_acl, &mut descriptor).context("desktop_provision_acl")?;
    let name: Vec<_> = station.encode_utf16().chain(Some(0)).collect();
    const CWF_CREATE_ONLY: u32 = 1;
    let handle = unsafe { create_station(name.as_ptr(), CWF_CREATE_ONLY, WINSTA_ALL_ACCESS, &mut attrs) };
    if handle.is_null() {
        return Err(io::Error::last_os_error()).context("desktop_create_station");
    }
    if unsafe { select_station(handle) } == 0 {
        return Err(io::Error::last_os_error()).context("desktop_select_station");
    }
    let desktop_acl = Acl(create_object_dacl(&operator,
        READ_CONTROL | DESKTOP_READOBJECTS | DESKTOP_CREATEWINDOW | DESKTOP_CREATEMENU |
            DESKTOP_WRITEOBJECTS | DESKTOP_ENUMERATE,
        GENERIC_ALL_ACCESS).context("desktop_provision_acl")?);
    let mut descriptor = windows::Win32::Security::SECURITY_DESCRIPTOR::default();
    let mut attrs = security_attributes(&desktop_acl, &mut descriptor).context("desktop_provision_acl")?;
    let name: Vec<_> = DESKTOP.encode_utf16().chain(Some(0)).collect();
    let desktop = unsafe { create_desktop(name.as_ptr(), std::ptr::null(), std::ptr::null_mut(), 0,
        GENERIC_ALL_ACCESS, &mut attrs) };
    if desktop.is_null() {
        return Err(io::Error::last_os_error()).context("desktop_create_thread");
    }
    // Handles and USER32 are retained by the dedicated process until exit.
    Ok(module)
}

#[cfg(yesdesk_standalone_helper)]
const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;

pub const STAGES: [([u8; 4], &str); 13] = [
    (*b"USR1", "desktop_user32"), (*b"EXP1", "desktop_exports"),
    (*b"STA1", "desktop_station"), (*b"DTP1", "desktop_thread"),
    (*b"FLG1", "desktop_flags"), (*b"VIS1", "desktop_visible"), (*b"NAM1", "desktop_name"),
    (*b"SCT1", "desktop_create_station"), (*b"SEL1", "desktop_select_station"),
    (*b"DCT1", "desktop_create_thread"), (*b"ACL1", "desktop_provision_acl"),
    (*b"IDN1", "desktop_provision_identity"), (*b"ARG1", "desktop_provision_arguments"),
];
pub fn desktop_frame(stage: &str) -> [u8; 4] {
    STAGES.iter().find(|(_, name)| *name == stage).map(|(tag, _)| *tag).unwrap_or(*b"DSK1")
}
pub fn desktop_stage(tag: &[u8]) -> Option<&'static str> {
    STAGES.iter().find(|(code, _)| code == tag).map(|(_, stage)| *stage)
}
