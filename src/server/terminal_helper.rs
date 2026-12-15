//! Terminal Helper Process
//!
//! This module implements a helper process that runs as the logged-in user and creates
//! the ConPTY + Shell. This is necessary because ConPTY has compatibility issues with
//! CreateProcessAsUserW when the ConPTY is created by a different user (SYSTEM service).
//!
//! Architecture:
//! ```
//! SYSTEM Service (terminal_service.rs)
//!     |
//!     +-- CreateProcessAsUserW --> Terminal Helper (this module, runs as user)
//!     |                                |
//!     |                                +-- CreateProcessW + ConPTY --> Shell
//!     |                                |
//!     +-- Named Pipes <----------------+
//! ```
//!
//! This module also contains Windows-specific utility functions used by terminal_service.rs:
//! - Named pipe creation and connection
//! - User token and SID handling
//! - Helper process launching

use hbb_common::{
    anyhow::{anyhow, Context, Result},
    log,
};
use portable_pty::{CommandBuilder, MasterPty, PtySize};
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io::{Read, Write},
    os::windows::{ffi::OsStrExt, io::FromRawHandle},
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};

use windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
            INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            Authorization::{
                SetEntriesInAclW, EXPLICIT_ACCESS_W, SET_ACCESS, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
                TRUSTEE_W,
            },
            CreateWellKnownSid, GetLengthSid, GetTokenInformation, InitializeSecurityDescriptor,
            SetSecurityDescriptorDacl, TokenSessionId, TokenUser, WinLocalSystemSid, ACE_FLAGS, ACL,
            PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_USER,
        },
        Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_ALL_ACCESS, FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_OVERLAPPED,
            FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING,
        },
        System::{
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject,
                JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            },
            Pipes::{
                ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
            },
            Threading::{
                CreateEventW, CreateProcessAsUserW, ResumeThread, WaitForMultipleObjects, WaitForSingleObject, CREATE_NO_WINDOW,
                CREATE_SUSPENDED,
                CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
                STARTUPINFOW,
            },
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        },
    },
};

// Re-export types needed by terminal_service.rs
pub use windows::Win32::{
    Foundation::{
        CloseHandle as WinCloseHandle, HANDLE as WinHANDLE, WAIT_OBJECT_0 as WIN_WAIT_OBJECT_0,
    },
    System::Threading::{
        GetExitCodeProcess as WinGetExitCodeProcess, TerminateProcess as WinTerminateProcess,
        WaitForSingleObject as WinWaitForSingleObject,
    },
};

#[path = "terminal_desktop.rs"]
mod terminal_desktop;
#[cfg(yesdesk_standalone_helper)]
pub use terminal_desktop::provision as provision_desktop;

/// User token wrapper for cross-module use.
///
/// Using newtype pattern for type safety. The inner value is `usize` to match
/// platform pointer size (32-bit on x86, 64-bit on x64).
/// Windows HANDLE is defined as `*mut c_void`, which has the same size as `usize`.
///
/// # Design Note
/// This type is defined here (terminal_helper.rs) for Windows and in
/// terminal_service.rs for non-Windows platforms. This avoids circular
/// dependencies while keeping the API consistent across platforms.
/// Both definitions MUST have identical public API (new, as_raw methods).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserToken(pub usize);

impl UserToken {
    /// Create a new UserToken from a raw handle value.
    pub fn new(handle: usize) -> Self {
        Self(handle)
    }

    /// Get the raw handle value.
    pub fn as_raw(&self) -> usize {
        self.0
    }
}

// Windows pipe access mode constants (not exported by windows crate)
const PIPE_ACCESS_INBOUND: u32 = 0x00000001;
const PIPE_ACCESS_OUTBOUND: u32 = 0x00000002;

// Named pipe configuration constants
const PIPE_BUFFER_SIZE: u32 = 65536; // 64KB for better throughput with large terminal output
const PIPE_DEFAULT_TIMEOUT_MS: u32 = 5000;
/// Timeout for waiting for helper process to connect to pipes
pub const PIPE_CONNECTION_TIMEOUT_MS: u32 = 10000;

/// Message type constants for helper protocol.
/// Used to distinguish between terminal data and control commands.
/// Note: Using non-zero values to make debugging easier (0x00 could indicate uninitialized memory).
pub const MSG_TYPE_DATA: u8 = 0x01;
pub const MSG_TYPE_RESIZE: u8 = 0x02;

/// Message header size: 1 byte type + 4 bytes length
pub const MSG_HEADER_SIZE: usize = 5;

/// Maximum payload size to prevent denial of service from malicious messages.
/// 16MB should be more than enough for any legitimate terminal data.
const MAX_PAYLOAD_SIZE: usize = 16 * 1024 * 1024;

/// Timeout in milliseconds to wait for helper process to exit gracefully before force termination.
/// Using 500ms to allow helper process enough time to clean up, especially under high system load.
pub const HELPER_GRACEFUL_EXIT_TIMEOUT_MS: u64 = 500;

/// Information about a launched helper process.
/// Contains both the process handle and PID for tracking and status checks.
pub struct HelperProcessInfo {
    /// Process handle for termination and waiting
    pub handle: HANDLE,
    /// Process ID for logging and status display
    pub pid: u32,
    pub job: Option<OwnedHandle>,
    #[cfg(not(yesdesk_standalone_helper))]
    pub desktop: Option<DesktopKeeper>,
}

/// Wrapper for Windows HANDLE that implements Send.
/// This is safe because Windows HANDLEs are valid across threads.
/// Note: We only implement Send, not Sync. The handle is protected by
/// Mutex in TerminalSession, so concurrent access is controlled there.
///
/// # Ownership and Cleanup
/// This type intentionally does NOT implement Drop. The handle is owned by
/// `TerminalSession` and explicitly closed in `TerminalSession::close_internal()`
/// after graceful shutdown logic (waiting for helper to exit, force termination if needed).
/// Implementing Drop here would interfere with that cleanup sequence.
#[derive(Debug)]
pub struct SendableHandle(HANDLE);

impl SendableHandle {
    /// Create a new SendableHandle from a raw HANDLE.
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    /// Get the raw HANDLE value.
    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

unsafe impl Send for SendableHandle {}

/// RAII wrapper for Windows HANDLE that automatically closes the handle on drop.
/// This ensures proper resource cleanup even when errors occur or code paths diverge.
pub struct OwnedHandle(HANDLE);

// HANDLEs are transferable between threads and the wrapper owns the close.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    /// Create a new OwnedHandle from a raw HANDLE.
    /// The handle will be closed when this OwnedHandle is dropped.
    pub fn new(handle: HANDLE) -> Self {
        Self(handle)
    }

    /// Consume the OwnedHandle and return the raw HANDLE without closing it.
    /// Use this when transferring ownership to another resource (e.g., File).
    pub fn into_raw(self) -> HANDLE {
        let handle = self.0;
        std::mem::forget(self); // Prevent Drop from closing the handle
        handle
    }

    /// Get the raw HANDLE value.
    pub fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard for helper process that terminates the process on drop.
/// This prevents helper process leaks when pipe connection fails or other errors occur.
///
/// Unlike OwnedHandle (which only closes the handle), this guard:
/// 1. Terminates the process using TerminateProcess
/// 2. Then closes the handle
///
/// Use `disarm()` to prevent termination when the helper is successfully handed off
/// to the terminal session for proper lifecycle management.
pub struct HelperProcessGuard {
    handle: HANDLE,
    pid: u32,
    armed: bool,
}

impl HelperProcessGuard {
    /// Create a new guard for a helper process.
    pub fn new(handle: HANDLE, pid: u32) -> Self {
        Self {
            handle,
            pid,
            armed: true,
        }
    }

    /// Get the raw process HANDLE.
    pub fn as_raw(&self) -> HANDLE {
        self.handle
    }

    /// Get the process ID.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Disarm the guard and return the raw HANDLE.
    /// After calling this, the guard will NOT terminate the process on drop.
    /// Use this when successfully handing off the helper to session management.
    pub fn disarm(self) -> HANDLE {
        let handle = self.handle;
        std::mem::forget(self); // Prevent Drop from running
        handle
    }
}

impl Drop for HelperProcessGuard {
    fn drop(&mut self) {
        if self.armed && self.handle != INVALID_HANDLE_VALUE && !self.handle.is_invalid() {
            log::warn!(
                "HelperProcessGuard: terminating leaked helper process (PID {})",
                self.pid
            );
            unsafe {
                // Terminate the process first
                let _ = WinTerminateProcess(self.handle, 1);
                // Then close the handle
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Encode a message for the helper protocol.
/// Format: [type: u8][length: u32 LE][payload: bytes]
pub fn encode_helper_message(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MSG_HEADER_SIZE + payload.len());
    msg.push(msg_type);
    msg.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    msg.extend_from_slice(payload);
    msg
}

/// Encode a resize message for the helper protocol.
/// Payload: rows (u16 LE) + cols (u16 LE)
pub fn encode_resize_message(rows: u16, cols: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4);
    payload.extend_from_slice(&rows.to_le_bytes());
    payload.extend_from_slice(&cols.to_le_bytes());
    encode_helper_message(MSG_TYPE_RESIZE, &payload)
}

/// Get the default shell for Windows.
pub fn get_default_shell() -> String {
    // Try PowerShell Core first (absolute paths only)
    let pwsh_paths = [
        "pwsh.exe",
        r"C:\Program Files\PowerShell\7\pwsh.exe",
        r"C:\Program Files\PowerShell\6\pwsh.exe",
    ];

    for path in &pwsh_paths {
        if std::path::Path::new(path).exists() {
            log::debug!("Found PowerShell Core: {}", path);
            return path.to_string();
        }
    }

    // Try Windows PowerShell
    let powershell_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    if std::path::Path::new(powershell_path).exists() {
        return powershell_path.to_string();
    }

    // Fallback to cmd.exe
    std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string())
}

/// Get the SID of the user from a token.
/// Returns a Vec<u8> containing the SID bytes.
pub fn get_user_sid_from_token(user_token: UserToken) -> Result<Vec<u8>> {
    let token_handle = HANDLE(user_token.as_raw() as _);

    // First call to get required buffer size
    let mut return_length = 0u32;
    let _ = unsafe { GetTokenInformation(token_handle, TokenUser, None, 0, &mut return_length) };

    if return_length == 0 {
        return Err(anyhow!(
            "Failed to get token information size: {}",
            std::io::Error::last_os_error()
        ));
    }

    // Allocate buffer and get token information
    let mut buffer = vec![0u8; return_length as usize];
    unsafe {
        GetTokenInformation(
            token_handle,
            TokenUser,
            Some(buffer.as_mut_ptr() as *mut c_void),
            return_length,
            &mut return_length,
        )
        .map_err(|e| anyhow!("Failed to get token information: {}", e))?;
    }

    // Extract SID from TOKEN_USER structure
    let token_user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    let sid_ptr = token_user.User.Sid;

    // Get SID length and copy to owned buffer
    let sid_length = unsafe { GetLengthSid(sid_ptr) };

    if sid_length == 0 {
        return Err(anyhow!("Invalid SID length"));
    }

    let mut sid_buffer = vec![0u8; sid_length as usize];
    unsafe {
        ptr::copy_nonoverlapping(
            sid_ptr.0 as *const u8,
            sid_buffer.as_mut_ptr(),
            sid_length as usize,
        );
    }

    Ok(sid_buffer)
}

/// Create a restricted DACL that only allows SYSTEM and a specific user.
/// Returns a pointer to the ACL that must be freed with LocalFree.
///
/// # Safety
///
/// This function is safe to call, but contains internal unsafe code that relies on
/// pointer lifetime guarantees:
///
/// - The `user_sid` slice must contain valid SID binary data.
/// - Internally, raw pointers to `system_sid_buffer` (stack-allocated) and `user_sid`
///   are stored in `TRUSTEE_W.ptstrName` fields. These pointers are only used during
///   the `SetEntriesInAclW` call, which occurs before either buffer goes out of scope.
/// - The returned ACL pointer is allocated by Windows and must be freed with `LocalFree`.
fn create_object_dacl(user_sid: &[u8], client_access: u32, system_access: u32) -> Result<*mut c_void> {
    // Create SYSTEM SID (well-known SID: S-1-5-18)
    // SAFETY: This buffer must outlive the TRUSTEE_W structures that reference it
    let mut system_sid_buffer = vec![0u8; 64]; // Max SID size
    let mut system_sid_size = system_sid_buffer.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            None, // No domain SID
            Some(PSID(system_sid_buffer.as_mut_ptr() as *mut c_void)),
            &mut system_sid_size,
        )
        .map_err(win32_io)?;
    }

    // Build EXPLICIT_ACCESS entries for SYSTEM and user
    // SAFETY: The ptstrName pointers below reference system_sid_buffer and user_sid.
    // These buffers must remain valid until SetEntriesInAclW returns.
    let mut explicit_access: [EXPLICIT_ACCESS_W; 2] = unsafe { std::mem::zeroed() };

    // Entry 0: SYSTEM - full access
    explicit_access[0].grfAccessPermissions = system_access;
    explicit_access[0].grfAccessMode = SET_ACCESS;
    explicit_access[0].grfInheritance = ACE_FLAGS(0); // No inheritance for pipes
    explicit_access[0].Trustee = TRUSTEE_W {
        pMultipleTrustee: ptr::null_mut(),
        MultipleTrusteeOperation: Default::default(),
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_USER,
        ptstrName: PWSTR::from_raw(system_sid_buffer.as_ptr() as *mut u16),
    };

    // Entry 1: User - only the client end of this pipe
    explicit_access[1].grfAccessPermissions = client_access;
    explicit_access[1].grfAccessMode = SET_ACCESS;
    explicit_access[1].grfInheritance = ACE_FLAGS(0); // No inheritance for pipes
                                                      // SAFETY: When TrusteeForm is TRUSTEE_IS_SID, ptstrName is interpreted as a PSID
                                                      // pointer, not a string pointer. The Windows API reuses this field for different
                                                      // purposes based on TrusteeForm. The SID binary data in user_sid is valid for
                                                      // the duration of this function call (until SetEntriesInAclW returns).
    explicit_access[1].Trustee = TRUSTEE_W {
        pMultipleTrustee: ptr::null_mut(),
        MultipleTrusteeOperation: Default::default(),
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_USER,
        ptstrName: PWSTR::from_raw(user_sid.as_ptr() as *mut u16),
    };

    // Create ACL from explicit access entries
    // After this call returns, system_sid_buffer and user_sid are no longer needed
    let mut new_acl: *mut ACL = ptr::null_mut();
    let result = unsafe {
        SetEntriesInAclW(
            Some(&explicit_access),
            None, // No existing ACL
            &mut new_acl,
        )
    };

    if result.0 != 0 {
        return Err(std::io::Error::from_raw_os_error(result.0 as i32).into());
    }

    if new_acl.is_null() {
        return Err(anyhow!("SetEntriesInAclW returned null ACL"));
    }

    Ok(new_acl as *mut c_void)
}

/// Create a named pipe with a restricted DACL.
/// Only SYSTEM and the specified user can access the pipe.
///
/// # Arguments
/// * `pipe_name` - The name of the pipe to create
/// * `read_by_server` - True if the service reads and the helper writes
/// * `user_token` - Required user token for creating restricted DACL
///
/// # Security
///
/// The restricted DACL limits pipe access to:
/// - SYSTEM account (the service)
/// - The specific user whose token was provided (the helper process)
///
/// This function requires a valid user_token and will fail if DACL creation fails,
/// rather than falling back to a less secure NULL DACL.
// SYNCHRONIZE and FILE_READ_ATTRIBUTES plus directional data access. GENERIC_WRITE
// also requests FILE_CREATE_PIPE_INSTANCE on named pipes.
fn pipe_client_access(read: bool) -> u32 {
    0x0010_0080 | if read { 0x0001 } else { 0x0002 }
}

#[cfg(not(yesdesk_standalone_helper))]
pub fn terminal_diagnostic(stage: &str, code: i32) {
    use std::{fs::OpenOptions, os::windows::fs::{MetadataExt, OpenOptionsExt}, path::PathBuf};
    use winapi::um::sysinfoapi::GetSystemDirectoryW;
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, time::{SystemTime, UNIX_EPOCH}};

    let mut system = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if len == 0 || len >= system.len() {
        return;
    }
    let path = PathBuf::from(OsString::from_wide(&system[..len]))
        .join("LogFiles").join("YESDesk-Terminal.log");
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if let Ok(mut file) = OpenOptions::new().create(true).append(true)
        .custom_flags(OPEN_REPARSE_POINT).open(path)
    {
        if let Ok(metadata) = file.metadata() {
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && metadata.len() < 4 * 1024 * 1024
            {
                let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
                let _ = writeln!(file, "{}.{:03} pid={} stage={stage} windows={code}",
                    timestamp.as_secs(), timestamp.subsec_millis(), std::process::id());
            }
        }
    }
}

pub fn create_named_pipe_server(
    pipe_name: &str,
    read_by_server: bool,
    user_token: UserToken,
) -> Result<HANDLE> {
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let sd_ptr = PSECURITY_DESCRIPTOR(&mut descriptor as *mut _ as *mut c_void);
    unsafe { InitializeSecurityDescriptor(sd_ptr, 1) }
        .map_err(win32_io).context("pipe_create")?;

    // Create restricted DACL - fail if this doesn't work (no NULL DACL fallback)
    let user_sid = get_user_sid_from_token(user_token).context("pipe_token_sid")?;
    let acl_ptr = create_object_dacl(&user_sid, pipe_client_access(!read_by_server), FILE_ALL_ACCESS.0)
        .context("pipe_dacl")?;

    // Set DACL on security descriptor
    unsafe {
        SetSecurityDescriptorDacl(sd_ptr, true, Some(acl_ptr as *const _ as *const _), false)
            .map_err(|e| {
                // Clean up ACL on error (ignore result - cleanup is best-effort, original error takes precedence)
                let _ = LocalFree(Some(HLOCAL(acl_ptr)));
                win32_io(e)
            }).context("pipe_create")?;
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr.0,
        bInheritHandle: false.into(),
    };

    let wide_name: Vec<u16> = OsStr::new(pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    const FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    let direction = if read_by_server { PIPE_ACCESS_INBOUND } else { PIPE_ACCESS_OUTBOUND };
    let access_mode = FILE_FLAGS_AND_ATTRIBUTES(direction | FILE_FLAG_OVERLAPPED.0 | FIRST_PIPE_INSTANCE);

    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR::from_raw(wide_name.as_ptr()),
            access_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, // max instances
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            PIPE_DEFAULT_TIMEOUT_MS,
            Some(&sa),
        )
    };

    let error = (handle == INVALID_HANDLE_VALUE).then(std::io::Error::last_os_error);
    unsafe { let _ = LocalFree(Some(HLOCAL(acl_ptr))); }
    if let Some(error) = error {
        return Err(error).context(if read_by_server { "pipe_create_output" } else { "pipe_create_input" });
    }
    #[cfg(not(yesdesk_standalone_helper))]
    terminal_diagnostic(if read_by_server { "pipe_created_output" } else { "pipe_created_input" }, 0);
    Ok(handle)
}

// The server handle was opened with FILE_FLAG_OVERLAPPED. Each transfer must
// keep its own event and OVERLAPPED alive until Windows completes or cancels it.
pub struct ServerPipe(OwnedHandle);

fn complete(
    handle: HANDLE, event: HANDLE, overlapped: &OVERLAPPED, timeout_ms: u32,
) -> std::io::Result<u32> {
    let wait = unsafe { WaitForSingleObject(event, timeout_ms) };
    let mut transferred = 0;
    if wait != WAIT_OBJECT_0 {
        let error = if wait == WAIT_TIMEOUT { std::io::Error::from_raw_os_error(1460) }
            else { std::io::Error::last_os_error() };
        unsafe {
            let _ = CancelIoEx(handle, Some(overlapped));
            let _ = GetOverlappedResult(handle, overlapped, &mut transferred, true);
        }
        return Err(error);
    }
    unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, false) }
        .map_err(win32_io)?;
    Ok(transferred)
}

fn win32_io(error: windows::core::Error) -> std::io::Error {
    let hr = error.code().0 as u32;
    std::io::Error::from_raw_os_error(
        if hr & 0xFFFF_0000 == 0x8007_0000 { (hr & 0xFFFF) as i32 } else { hr as i32 }
    )
}

fn pipe_event() -> std::io::Result<OwnedHandle> {
    unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map(OwnedHandle::new).map_err(win32_io)
}

impl ServerPipe {
    fn transfer(&self, read: Option<&mut [u8]>, write: &[u8], timeout_ms: u32) -> std::io::Result<usize> {
        let handle = self.0.as_raw();
        let event = pipe_event()?;
        let mut operation = OVERLAPPED { hEvent: event.as_raw(), ..Default::default() };
        let mut transferred = 0;
        let result = unsafe {
            match read {
                Some(buffer) => ReadFile(handle, Some(buffer), Some(&mut transferred), Some(&mut operation)),
                None => WriteFile(handle, Some(write), Some(&mut transferred), Some(&mut operation)),
            }
        };
        match result.map_err(win32_io) {
            Ok(()) => Ok(transferred as usize),
            Err(error) if error.raw_os_error() == Some(ERROR_IO_PENDING.0 as i32) =>
                complete(handle, event.as_raw(), &operation, timeout_ms).map(|size| size as usize),
            Err(error) => Err(error),
        }
    }

    pub fn startup(&mut self, terminal_id: i32, timeout_ms: u32) -> Result<()> {
        let started = std::time::Instant::now();
        let mut progress = StartupProgress::default();
        loop {
            let mut frame = [0u8; 8];
            let mut offset = 0;
            while offset < frame.len() {
                let remaining = timeout_ms.saturating_sub(started.elapsed().as_millis() as u32);
                let count = self.transfer(Some(&mut frame[offset..]), &[], remaining)
                    .context("helper_ready")?;
                if count == 0 {
                    return Err(anyhow!("helper_ready"));
                }
                offset += count;
            }
            match progress.accept(frame)? {
                StartupEvent::Entry(session) => log::info!(
                    "Terminal id={terminal_id} stage=helper_entry helper_session={session}"
                ),
                StartupEvent::NonInteractive => {
                    log::info!("Terminal id={terminal_id} stage=helper_desktop visible=false");
                    #[cfg(not(yesdesk_standalone_helper))]
                    terminal_diagnostic("desktop_verified", 0);
                }
                StartupEvent::Ready => return Ok(()),
            }
        }
    }
}

#[derive(Default)]
struct StartupProgress {
    entered: bool,
    noninteractive: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum StartupEvent {
    Entry(u32),
    NonInteractive,
    Ready,
}

impl StartupProgress {
    fn accept(&mut self, frame: [u8; 8]) -> Result<StartupEvent> {
        let data = u32::from_le_bytes(frame[4..].try_into().unwrap());
        let code = data as i32;
        match &frame[..4] {
            b"ENT1" if !self.entered => {
                self.entered = true;
                Ok(StartupEvent::Entry(data))
            }
            b"NIS1" if self.entered && !self.noninteractive && code == 0 => {
                self.noninteractive = true;
                Ok(StartupEvent::NonInteractive)
            }
            b"RDY1" if self.noninteractive && code == 0 => Ok(StartupEvent::Ready),
            tag if self.entered && !self.noninteractive && terminal_desktop::desktop_stage(tag).is_some() =>
                Err(std::io::Error::from_raw_os_error(code)).context(terminal_desktop::desktop_stage(tag).unwrap()),
            b"DSK1" if self.entered => Err(std::io::Error::from_raw_os_error(code)).context("helper_desktop"),
            b"PTY1" if self.noninteractive => Err(std::io::Error::from_raw_os_error(code)).context("conpty"),
            b"CMD1" if self.noninteractive => Err(std::io::Error::from_raw_os_error(code)).context("shell_spawn"),
            b"EXT1" if self.noninteractive => Err(std::io::Error::from_raw_os_error(code)).context("shell_exit"),
            _ => Err(anyhow!("helper_ready")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_helper_exit, helper_exit_status, startup_error, StartupEvent, StartupProgress};

    #[test]
    fn startup_reports_windows_stages_and_requires_noninteractive_desktop() {
        let mut progress = StartupProgress::default();
        assert!(progress.accept(*b"RDY1\0\0\0\0").is_err());
        assert_eq!(progress.accept(*b"ENT1\x03\0\0\0").unwrap(), StartupEvent::Entry(3));
        assert!(progress.accept(*b"ENT1\x03\0\0\0").is_err());
        assert!(progress.accept(*b"RDY1\0\0\0\0").is_err());
        let error = progress.accept(*b"DSK1\x05\0\0\0").unwrap_err();
        assert_eq!(startup_error(&error), ("helper_desktop", 5));
        let error = progress.accept(*b"USR1\x5a\x04\0\0").unwrap_err();
        assert_eq!(startup_error(&error), ("desktop_user32", 1114));
        assert_eq!(progress.accept(*b"NIS1\0\0\0\0").unwrap(), StartupEvent::NonInteractive);
        let error = progress.accept(*b"PTY1\x05\0\0\0").unwrap_err();
        assert_eq!(startup_error(&error), ("conpty", 5));
        let error = progress.accept(*b"CMD1\x02\0\0\0").unwrap_err();
        assert_eq!(startup_error(&error), ("shell_spawn", 2));
        assert!(progress.accept(*b"prompt##").is_err());
        assert_eq!(progress.accept(*b"RDY1\0\0\0\0").unwrap(), StartupEvent::Ready);
    }

    #[test]
    fn early_exit_preserves_loader_and_windows_status() {
        for stage in ["helper_arguments", "helper_bootstrap", "pipe_input", "pipe_output",
                      "conpty_io", "helper_desktop", "helper_session"] {
            assert_eq!(startup_error(&decode_helper_exit(helper_exit_status(stage, 5) as u32)), (stage, 5));
        }
        assert_eq!(startup_error(&decode_helper_exit(0x5945_007e)), ("helper_loader", 126));
        assert_eq!(startup_error(&decode_helper_exit(0xc000_0142)), ("helper_exit", -1073741502));
    }
}

impl Read for ServerPipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        match self.transfer(Some(buffer), &[], 30_000) {
            Err(error) if error.raw_os_error() == Some(ERROR_BROKEN_PIPE.0 as i32) => Ok(0),
            Err(error) if error.raw_os_error() == Some(1460) => Err(std::io::ErrorKind::WouldBlock.into()),
            result => result,
        }
    }
}

impl Write for ServerPipe {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.transfer(None, buffer, 10_000)
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

// Distinguish our early startup failures from a Windows loader/exception exit status.
pub fn helper_exit_status(stage: &str, code: i32) -> i32 {
    let tag = match stage {
        "helper_arguments" => 0x5941,
        "helper_bootstrap" => 0x5942,
        "pipe_input" => 0x5943,
        "pipe_output" => 0x5944,
        "conpty_io" => 0x5946,
        "helper_desktop" => 0x5947,
        "helper_session" => 0x5948,
        "pipe_open_input" => 0x5949,
        "pipe_open_output" => 0x594a,
        _ => return if code == 0 { 1 } else { code },
    };
    (tag << 16) | code.clamp(0, 0xffff)
}

fn decode_helper_exit(code: u32) -> hbb_common::anyhow::Error {
    let stage = match code >> 16 {
        0x5941 => "helper_arguments",
        0x5942 => "helper_bootstrap",
        0x5943 => "pipe_input",
        0x5944 => "pipe_output",
        0x5945 => "helper_loader",
        0x5946 => "conpty_io",
        0x5947 => "helper_desktop",
        0x5948 => "helper_session",
        0x5949 => "pipe_open_input",
        0x594a => "pipe_open_output",
        _ => return anyhow!(std::io::Error::from_raw_os_error(code as i32)).context("helper_exit"),
    };
    anyhow!(std::io::Error::from_raw_os_error((code & 0xffff) as i32)).context(stage)
}

pub fn helper_exit_error(helper: HANDLE) -> hbb_common::anyhow::Error {
    let mut code = 0;
    match unsafe { WinGetExitCodeProcess(helper, &mut code) }.map_err(win32_io) {
        Ok(()) => {
            log::warn!("Terminal helper exited before readiness: status=0x{code:08X}");
            decode_helper_exit(code)
        }
        Err(error) => anyhow!(error).context("helper_exit"),
    }
}

pub fn wait_for_pipe_connection(
    pipe_handle: OwnedHandle, helper: HANDLE, helper_pid: u32, read_by_helper: bool,
    timeout_ms: u32,
) -> Result<ServerPipe> {
    let (stage, pid_stage) = if read_by_helper {
        ("pipe_connect_input", "pipe_pid_input")
    } else {
        ("pipe_connect_output", "pipe_pid_output")
    };
    let event = pipe_event().context(stage)?;
    let mut operation = OVERLAPPED { hEvent: event.as_raw(), ..Default::default() };
    let handle = pipe_handle.as_raw();
    match unsafe { ConnectNamedPipe(handle, Some(&mut operation)) }.map_err(win32_io) {
        Ok(()) => {}
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED.0 as i32) => {}
        Err(error) if error.raw_os_error() == Some(ERROR_IO_PENDING.0 as i32) => {
            let wait = unsafe { WaitForMultipleObjects(&[event.as_raw(), helper], false, timeout_ms) };
            if wait != WAIT_OBJECT_0 {
                let wait_error = std::io::Error::last_os_error();
                unsafe {
                    let _ = CancelIoEx(handle, Some(&operation));
                    let _ = GetOverlappedResult(handle, &operation, &mut 0, true);
                }
                if wait.0 == WAIT_OBJECT_0.0 + 1 {
                    return Err(helper_exit_error(helper));
                }
                let error = if wait == WAIT_TIMEOUT {
                    std::io::Error::from_raw_os_error(1460)
                } else {
                    wait_error
                };
                return Err(error).context(stage);
            }
            unsafe { GetOverlappedResult(handle, &operation, &mut 0, false) }
                .map_err(win32_io).context(stage)?;
        }
        Err(error) => return Err(error).context(stage),
    }
    let mut client = 0;
    unsafe { GetNamedPipeClientProcessId(handle, &mut client) }
        .map_err(win32_io).context(pid_stage)?;
    if client != helper_pid {
        return Err(std::io::Error::from_raw_os_error(5)).context(pid_stage);
    }
    log::info!("Terminal helper pid={helper_pid} stage={pid_stage} status=ok");
    #[cfg(not(yesdesk_standalone_helper))]
    terminal_diagnostic(pid_stage, 0);
    Ok(ServerPipe(pipe_handle))
}

pub fn startup_error(error: &hbb_common::anyhow::Error) -> (&'static str, i32) {
    let code = error.chain().find_map(|cause| {
        cause.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)
    }).unwrap_or(0);
    let description = error.to_string();
    if let Some((_, stage)) = terminal_desktop::STAGES.iter().find(|(_, stage)| *stage == description) {
        return (stage, code);
    }
    let stage = match description.as_str() {
        "desktop_provision" => "desktop_provision",
        "desktop_provision_arguments" => "desktop_provision_arguments",
        "desktop_session" => "desktop_session",
        "desktop_logon_sid" => "desktop_logon_sid",
        "pipe_create" => "pipe_create",
        "pipe_input" => "pipe_input",
        "pipe_output" => "pipe_output",
        "pipe_token_sid" => "pipe_token_sid",
        "pipe_dacl" => "pipe_dacl",
        "pipe_create_input" => "pipe_create_input",
        "pipe_create_output" => "pipe_create_output",
        "pipe_open_input" => "pipe_open_input",
        "pipe_open_output" => "pipe_open_output",
        "pipe_connect_input" => "pipe_connect_input",
        "pipe_connect_output" => "pipe_connect_output",
        "pipe_pid_input" => "pipe_pid_input",
        "pipe_pid_output" => "pipe_pid_output",
        "helper_exit" => "helper_exit",
        "helper_arguments" => "helper_arguments",
        "helper_bootstrap" => "helper_bootstrap",
        "helper_loader" => "helper_loader",
        "helper_desktop" => "helper_desktop",
        "helper_session" => "helper_session",
        "conpty_io" => "conpty_io",
        "shell_exit" => "shell_exit",
        "helper_create" => "helper_create",
        "helper_environment" => "helper_environment",
        "helper_job" => "helper_job",
        "helper_resume" => "helper_resume",
        "helper_ready" => "helper_ready",
        "conpty" => "conpty",
        "shell_spawn" => "shell_spawn",
        _ => "service",
    };
    (stage, code)
}

fn helper_startup_frame(pipe: &mut File, tag: &[u8; 4], code: i32) -> std::io::Result<()> {
    let mut frame = [0u8; 8];
    frame[..4].copy_from_slice(tag);
    frame[4..].copy_from_slice(&code.to_le_bytes());
    pipe.write_all(&frame)
}

/// Launch terminal helper process as the logged-in user using the provided token.
/// The helper process creates ConPTY and shell, communicating via named pipes.
/// This uses CreateProcessAsUserW directly with the user token, which works because
/// the helper process itself doesn't need ConPTY - it creates ConPTY internally.
///
/// Returns HelperProcessInfo containing the process handle and PID.

/// RAII guard for environment block cleanup.
/// Ensures DestroyEnvironmentBlock is called even if an error occurs.
struct EnvironmentBlockGuard {
    ptr: *mut c_void,
}

impl Drop for EnvironmentBlockGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                // Ignore result: DestroyEnvironmentBlock failure is non-critical during cleanup
                let _ = DestroyEnvironmentBlock(self.ptr);
            }
        }
    }
}

#[cfg(not(yesdesk_standalone_helper))]
fn pin_native_helper(path: &std::path::Path) -> Result<File> {
    use sha2::{Digest, Sha256};
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};

    let expected = option_env!("YESDESK_TERMINAL_HELPER_SHA256")
        .filter(|value| value.len() == 64)
        .context("Missing Client build identity for the native terminal helper")?;
    // Keep write and delete sharing disabled until CreateProcessAsUserW has mapped the image.
    let mut file = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ.0).open(path)?;
    if file.metadata()?.len() > 32 * 1024 * 1024 {
        return Err(anyhow!("Invalid native terminal helper size"));
    }
    let mut sha = Sha256::new();
    std::io::copy(&mut file, &mut sha)?;
    if !format!("{:x}", sha.finalize()).eq_ignore_ascii_case(expected) {
        return Err(anyhow!("Native terminal helper SHA-256 mismatch"));
    }
    Ok(file)
}

#[cfg(not(yesdesk_standalone_helper))]
pub struct DesktopKeeper(std::process::Child);

#[cfg(not(yesdesk_standalone_helper))]
impl Drop for DesktopKeeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(not(yesdesk_standalone_helper))]
fn terminal_logon_sid(user_token: UserToken) -> Result<Vec<u8>> {
    use windows::Win32::Security::{TokenLogonSid, TOKEN_GROUPS};
    let handle = HANDLE(user_token.as_raw() as _);
    let mut length = 0;
    let _ = unsafe { GetTokenInformation(handle, TokenLogonSid, None, 0, &mut length) };
    if length < std::mem::size_of::<TOKEN_GROUPS>() as u32 || length > 1024 {
        return Err(std::io::Error::last_os_error()).context("desktop_logon_sid");
    }
    // TOKEN_GROUPS contains pointers and must be aligned on x64.
    let mut buffer = vec![0usize; (length as usize + std::mem::size_of::<usize>() - 1) / std::mem::size_of::<usize>()];
    unsafe { GetTokenInformation(handle, TokenLogonSid, Some(buffer.as_mut_ptr().cast()), length, &mut length) }
        .map_err(win32_io).context("desktop_logon_sid")?;
    let groups = unsafe { &*buffer.as_ptr().cast::<TOKEN_GROUPS>() };
    let entry = groups.Groups[0];
    const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;
    if groups.GroupCount != 1 || entry.Attributes & SE_GROUP_LOGON_ID != SE_GROUP_LOGON_ID ||
        entry.Sid.0.is_null() || unsafe { GetLengthSid(entry.Sid) } != 20
    {
        return Err(std::io::Error::from_raw_os_error(1337)).context("desktop_logon_sid");
    }
    Ok(unsafe { std::slice::from_raw_parts(entry.Sid.0.cast::<u8>(), 20) }.to_vec())
}

#[cfg(not(yesdesk_standalone_helper))]
fn provision_station(exe: &std::path::Path, station: &str, user_token: UserToken) -> Result<DesktopKeeper> {
    use std::{os::windows::process::CommandExt, process::{Command, Stdio}, sync::mpsc};
    let sid = terminal_logon_sid(user_token)?;
    let hex: String = sid.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut child = DesktopKeeper(Command::new(exe)
        .args(["--provision-desktop", station, &hex])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn().context("desktop_provision")?);
    let mut stdout = child.0.stdout.take().context("desktop_provision")?;
    let (send, receive) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let mut frame = [0u8; 8];
        let _ = send.send(stdout.read_exact(&mut frame).map(|_| frame));
    });
    let frame = receive.recv_timeout(Duration::from_secs(3))
        .map_err(|_| std::io::Error::from_raw_os_error(1460)).context("desktop_provision")?
        .context("desktop_provision")?;
    let code = i32::from_le_bytes(frame[4..].try_into().unwrap());
    if &frame[..4] != b"WIN1" || code != 0 {
        return Err(std::io::Error::from_raw_os_error(code))
            .context(terminal_desktop::desktop_stage(&frame[..4]).unwrap_or("desktop_provision"));
    }
    terminal_diagnostic("desktop_provisioned", 0);
    Ok(child)
}

#[cfg(not(yesdesk_standalone_helper))]
pub fn launch_terminal_helper_with_token(
    user_token: UserToken,
    input_pipe_name: &str,
    output_pipe_name: &str,
    terminal_id: i32,
    rows: u16,
    cols: u16,
    shell: &str,
) -> Result<HelperProcessInfo> {
    if !matches!(shell, "" | "cmd" | "powershell") {
        return Err(anyhow!("Invalid Windows shell"));
    }
    let job = if !shell.is_empty() {
        let handle = OwnedHandle::new(unsafe { CreateJobObjectW(None, PCWSTR::null()) }.map_err(win32_io).context("helper_job")?);
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                handle.as_raw(),
                JobObjectExtendedLimitInformation,
                &limits as *const _ as _,
                std::mem::size_of_val(&limits) as u32,
            ).map_err(win32_io).context("helper_job")?;
        }
        Some(handle)
    } else {
        None
    };
    let client = std::env::current_exe().context("helper_create")?;
    let (exe_path, _pinned_helper, prefix) = if job.is_some() {
        let helper = client.with_file_name("YesDeskTerminalHelper.exe");
        let pinned = pin_native_helper(&helper).context("helper_loader")?;
        (helper, Some(pinned), "")
    } else {
        (client, None, "--terminal-helper ")
    };

    let token = HANDLE(user_token.as_raw() as _);
    let mut session = 0_u32;
    let mut size = 0_u32;
    let token_session = unsafe {
        GetTokenInformation(token, TokenSessionId, Some((&mut session as *mut u32).cast()),
            std::mem::size_of::<u32>() as u32, &mut size)
    }.map(|_| session).map_err(win32_io);
    let expected_session = if job.is_some() {
        Some(token_session.context("helper_session")?)
    } else {
        token_session.ok()
    };
    let server_session = process_session(std::process::id()).ok();
    log::info!("Terminal id={terminal_id} stage=helper_launch server_session={server_session:?} token_session={expected_session:?}");
    let (station, desktop) = if job.is_some() {
        // Window stations are session-local. Do not silently relocate the
        // operator token or use the visible station of a Console/RDP session.
        if expected_session.is_none() || expected_session != server_session {
            return Err(std::io::Error::from_raw_os_error(87)).context("desktop_session");
        }
        let station = format!("YESDesk-{}", uuid::Uuid::new_v4().simple());
        terminal_diagnostic("desktop_provision_start", 0);
        let keeper = provision_station(&exe_path, &station, user_token)?;
        (station, Some(keeper))
    } else {
        (String::new(), None)
    };
    let cmd_args = format!(
        "{prefix}{input_pipe_name} {output_pipe_name} {rows} {cols} {terminal_id} {shell} {station}"
    );

    // Convert exe path to wide string for lpApplicationName
    let exe_path_wide: Vec<u16> = OsStr::new(exe_path.as_os_str())
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let cwd: Vec<u16> = exe_path.parent().context("helper_create")?.as_os_str()
        .encode_wide().chain(std::iter::once(0)).collect();

    // Command line must include exe name as first argument per Windows convention
    let cmd_line = format!("\"{}\" {}", exe_path.display(), cmd_args);
    let mut cmd_wide: Vec<u16> = OsStr::new(&cmd_line)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut desktop_path: Vec<u16> = format!("{station}\\{}", terminal_desktop::DESKTOP)
        .encode_utf16().chain(Some(0)).collect();
    if desktop.is_some() {
        si.lpDesktop = PWSTR::from_raw(desktop_path.as_mut_ptr());
    }

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    // Create environment block for the user with RAII cleanup
    let mut environment: *mut c_void = ptr::null_mut();
    let env_result = unsafe {
        CreateEnvironmentBlock(
            &mut environment,
            Some(HANDLE(user_token.as_raw() as _)),
            job.is_none(),
        )
    };
    let env_ok = env_result.is_ok();
    let _env_guard = if env_ok && !environment.is_null() {
        Some(EnvironmentBlockGuard { ptr: environment })
    } else if job.is_some() {
        env_result.map_err(win32_io).context("helper_environment")?;
        return Err(anyhow!("helper_environment"));
    } else {
        log::warn!("Failed to create environment block, using default");
        None
    };

    let mut creation_flags = CREATE_NO_WINDOW;
    if env_ok {
        creation_flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    if job.is_some() {
        creation_flags |= CREATE_SUSPENDED;
    }

    // Use lpApplicationName to pass exe path separately from command line
    // This avoids potential issues with special characters in the exe path
    let result = unsafe {
        CreateProcessAsUserW(
            Some(HANDLE(user_token.as_raw() as _)),
            PCWSTR::from_raw(exe_path_wide.as_ptr()), // lpApplicationName: exe path
            Some(PWSTR::from_raw(cmd_wide.as_mut_ptr())), // lpCommandLine: full command
            None,
            None,
            false, // Don't inherit handles
            creation_flags,
            if env_ok { Some(environment) } else { None },
            PCWSTR::from_raw(cwd.as_ptr()),
            &si,
            &mut pi,
        )
    };

    // Environment block cleanup is handled by _env_guard's Drop

    result.map_err(win32_io).context("helper_create")?;

    let process = HelperProcessGuard::new(pi.hProcess, pi.dwProcessId);
    let thread = OwnedHandle::new(pi.hThread);
    if let Some(job) = &job {
        let child_session = process_session(pi.dwProcessId).context("helper_session")?;
        log::info!("Terminal id={terminal_id} stage=helper_created_suspended pid={} helper_session={child_session}", pi.dwProcessId);
        if Some(child_session) != expected_session {
            return Err(anyhow!("helper_session"));
        }
        unsafe { AssignProcessToJobObject(job.as_raw(), process.as_raw()) }.map_err(win32_io).context("helper_job")?;
        if unsafe { ResumeThread(thread.as_raw()) } == u32::MAX {
            return Err(std::io::Error::last_os_error()).context("helper_resume");
        }
    }

    log::info!("Terminal id={terminal_id} stage=helper_create status=ok pid={}", pi.dwProcessId);
    // Return process info for tracking
    Ok(HelperProcessInfo {
        handle: process.disarm(),
        pid: pi.dwProcessId,
        job,
        desktop,
    })
}

/// Check if a helper process is still running.
/// Returns true if the process is running, false if it has exited.
pub fn is_helper_process_running(handle: HANDLE) -> bool {
    let wait_result = unsafe { WaitForSingleObject(handle, 0) };
    // WAIT_TIMEOUT (258) means process is still running
    // WAIT_OBJECT_0 (0) means process has exited
    wait_result != WAIT_OBJECT_0
}

fn process_session(pid: u32) -> std::io::Result<u32> {
    let mut session = 0_u32;
    let ok = unsafe { winapi::um::processthreadsapi::ProcessIdToSessionId(pid, &mut session) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(session)
}

/// Run terminal helper process
/// Args: --terminal-helper <input_pipe_name> <output_pipe_name> <rows> <cols> <terminal_id>
pub fn run_terminal_helper(args: &[String]) -> Result<()> {
    if args.len() != 5 && (args.len() != 7
        || !matches!(args[5].as_str(), "cmd" | "powershell")
        || !terminal_desktop::valid_station(&args[6]))
    {
        return Err(anyhow!("helper_arguments"));
    }
    let input_pipe_name = &args[0];
    let output_pipe_name = &args[1];
    let rows: u16 = args[2].parse().context("helper_arguments")?;
    let cols: u16 = args[3].parse().context("helper_arguments")?;
    let terminal_id: i32 = args[4].parse().context("helper_arguments")?;
    if rows == 0 || cols == 0 || rows > i16::MAX as u16 || cols > i16::MAX as u16 {
        return Err(anyhow!("helper_arguments"));
    }
    let corporate = args.get(5).is_some();
    let session = process_session(std::process::id());
    log::info!("Terminal id={terminal_id} stage=helper_entry pid={} session={:?}",
        std::process::id(), session.as_ref().ok());

    // Report startup through the existing PID-verified pipe. The operator
    // profile and a writable log directory are not required.
    let input_pipe = open_pipe(input_pipe_name, true).context("pipe_open_input")?;
    let mut output_pipe = open_pipe(output_pipe_name, false).context("pipe_open_output")?;
    let _desktop = if corporate {
        let session = session.context("helper_session")?;
        helper_startup_frame(&mut output_pipe, b"ENT1", session as i32).context("helper_ready")?;
        let verified = match terminal_desktop::verify(&args[6]) {
            Ok(verified) => verified,
            Err(error) => {
                let (stage, code) = startup_error(&error);
                let frame = terminal_desktop::desktop_frame(stage);
                let _ = helper_startup_frame(&mut output_pipe, &frame, code);
                return Err(error);
            }
        };
        helper_startup_frame(&mut output_pipe, b"NIS1", 0).context("helper_ready")?;
        Some(verified)
    } else {
        None
    };

    // Create ConPTY and shell
    let pty_size = PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    };

    let pty_system = portable_pty::native_pty_system();
    log::info!("Terminal id={terminal_id} stage=conpty");
    let pty_pair = match pty_system.openpty(pty_size) {
        Ok(pty) => pty,
        Err(error) => {
            if corporate { let _ = helper_startup_frame(&mut output_pipe, b"PTY1", startup_error(&error).1); }
            return Err(error).context("conpty");
        }
    };

    let cmd = match args.get(5).map(String::as_str) {
        None => CommandBuilder::new(get_default_shell()),
        Some(shell @ ("cmd" | "powershell")) => {
            use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
            let mut directory = [0u16; 260];
            let length = unsafe {
                winapi::um::sysinfoapi::GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32)
            } as usize;
            if length == 0 || length >= directory.len() {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if corporate { let _ = helper_startup_frame(&mut output_pipe, b"CMD1", code); }
                return Err(anyhow!("shell_spawn"));
            }
            let directory = PathBuf::from(OsString::from_wide(&directory[..length]));
            if shell == "cmd" {
                let mut cmd = CommandBuilder::new(directory.join("cmd.exe"));
                cmd.args(["/D", "/Q", "/K", "chcp 65001 >nul"]);
                cmd
            } else {
                let mut cmd = CommandBuilder::new(directory.join(r"WindowsPowerShell\v1.0\powershell.exe"));
                let encoding = "[Console]::InputEncoding=[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)";
                let script = if corporate {
                    // The Windows PowerShell console host otherwise uses PSReadLine's
                    // history mutex on the private window station. Keep line input
                    // local to this process and leave the operator's profile alone.
                    concat!(
                        "[Console]::InputEncoding=[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false); ",
                        "Remove-Module -Name PSReadLine -ErrorAction SilentlyContinue; ",
                        "function global:PSConsoleHostReadLine { [Console]::ReadLine() }"
                    )
                } else {
                    encoding
                };
                cmd.args(["-NoLogo", "-NoProfile", "-NoExit", "-Command", script]);
                cmd
            }
        }
        _ => return Err(anyhow!("Invalid Windows shell")),
    };
    log::info!("Terminal id={terminal_id} stage=shell_spawn");
    let mut child = match pty_pair.slave.spawn_command(cmd) {
        Ok(child) => child,
        Err(error) => {
            if corporate { let _ = helper_startup_frame(&mut output_pipe, b"CMD1", startup_error(&error).1); }
            return Err(error).context("shell_spawn");
        }
    };

    // Explicitly drop slave after spawning to release resources
    drop(pty_pair.slave);

    let pid = child.process_id().unwrap_or(0);
    log::debug!("Shell started with PID: {}", pid);

    let mut pty_writer = pty_pair
        .master
        .take_writer()
        .context("conpty_io")?;

    let mut pty_reader = pty_pair
        .master
        .try_clone_reader()
        .context("conpty_io")?;

    if corporate {
        if let Some(exit) = child.try_wait().context("shell_exit")? {
            let code = exit.exit_code() as i32;
            let _ = helper_startup_frame(&mut output_pipe, b"EXT1", code);
            return Err(std::io::Error::from_raw_os_error(code)).context("shell_exit");
        }
        helper_startup_frame(&mut output_pipe, b"RDY1", 0).context("helper_ready")?;
        log::info!("Terminal id={terminal_id} stage=helper_ready status=ok");
    }

    // Wrap pty_pair.master in Arc<Mutex> for sharing with input thread (for resize).
    let pty_master: Arc<Mutex<Box<dyn MasterPty + Send>>> = Arc::new(Mutex::new(pty_pair.master));

    let exiting = Arc::new(AtomicBool::new(false));

    // Thread: Read from input pipe, parse messages, write data to PTY or handle control commands
    let exiting_clone = exiting.clone();
    let pty_master_clone = pty_master.clone();
    let input_thread = thread::spawn(move || {
        let mut input_pipe = input_pipe;
        let mut header_buf = [0u8; MSG_HEADER_SIZE];
        let mut payload_buf = vec![0u8; 4096];

        loop {
            if exiting_clone.load(Ordering::SeqCst) {
                break;
            }

            // Read message header
            match read_exact_or_eof(&mut input_pipe, &mut header_buf) {
                Ok(false) => {
                    log::debug!("Input pipe EOF");
                    break;
                }
                Ok(true) => {}
                Err(e) => {
                    log::error!("Input pipe header read error: {}", e);
                    break;
                }
            }

            let msg_type = header_buf[0];
            let payload_len =
                u32::from_le_bytes([header_buf[1], header_buf[2], header_buf[3], header_buf[4]])
                    as usize;

            // Validate payload length to prevent denial of service
            if payload_len > MAX_PAYLOAD_SIZE {
                log::error!(
                    "Payload too large: {} bytes (max {})",
                    payload_len,
                    MAX_PAYLOAD_SIZE
                );
                break;
            }

            // Ensure payload buffer is large enough
            if payload_buf.len() < payload_len {
                payload_buf.resize(payload_len, 0);
            }

            // Read payload
            if payload_len > 0 {
                match read_exact_or_eof(&mut input_pipe, &mut payload_buf[..payload_len]) {
                    Ok(false) => {
                        log::debug!("Input pipe EOF during payload read");
                        break;
                    }
                    Ok(true) => {}
                    Err(e) => {
                        log::error!("Input pipe payload read error: {}", e);
                        break;
                    }
                }
            }

            match msg_type {
                MSG_TYPE_DATA => {
                    // Write terminal data to PTY
                    if let Err(e) = pty_writer.write_all(&payload_buf[..payload_len]) {
                        log::error!("PTY write error: {}", e);
                        break;
                    }
                    if let Err(e) = pty_writer.flush() {
                        log::error!("PTY flush error: {}", e);
                        break;
                    }
                }
                MSG_TYPE_RESIZE => {
                    if payload_len >= 4 {
                        let rows = u16::from_le_bytes([payload_buf[0], payload_buf[1]]);
                        let cols = u16::from_le_bytes([payload_buf[2], payload_buf[3]]);
                        log::debug!("Resize: {}x{}", cols, rows);
                        if let Ok(master) = pty_master_clone.lock() {
                            let _ = master.resize(PtySize {
                                rows,
                                cols,
                                pixel_width: 0,
                                pixel_height: 0,
                            });
                        }
                    }
                }
                _ => {
                    // Unknown type may indicate data corruption - stop to avoid parse errors
                    log::error!("Unknown message type: {}, terminating", msg_type);
                    break;
                }
            }
        }
        log::debug!("Input thread exiting");
    });

    // Thread: Read from PTY, write to output pipe
    let exiting_clone = exiting.clone();
    let output_thread = thread::spawn(move || {
        let mut output_pipe = output_pipe;
        let mut buf = vec![0u8; 4096];
        loop {
            if exiting_clone.load(Ordering::SeqCst) {
                break;
            }
            match pty_reader.read(&mut buf) {
                Ok(0) => {
                    log::debug!("PTY EOF");
                    break;
                }
                Ok(n) => {
                    if let Err(e) = output_pipe.write_all(&buf[..n]) {
                        log::error!("Output pipe write error: {}", e);
                        break;
                    }
                    if let Err(e) = output_pipe.flush() {
                        log::error!("Output pipe flush error: {}", e);
                        break;
                    }
                }
                Err(e) => {
                    if e.kind() != std::io::ErrorKind::WouldBlock {
                        log::error!("PTY read error: {}", e);
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
        log::debug!("Output thread exiting");
    });

    // Wait for child process to exit
    let exit_status = child.wait();
    log::info!("Shell exited: {:?}", exit_status);
    // After RDY1, a loader failure can still race the first shell status
    // check. Preserve the native exit status for the service and close IPC.
    if corporate {
        if let Ok(status) = &exit_status {
            let code = status.exit_code();
            if code >= 0xC000_0000 {
                return Err(std::io::Error::from_raw_os_error(code as i32)).context("shell_exit");
            }
        }
    }

    exiting.store(true, Ordering::SeqCst);

    // Wait for threads
    let _ = input_thread.join();
    let _ = output_thread.join();

    // pty_master will be dropped here, releasing PTY resources
    drop(pty_master);

    log::info!("Terminal helper exiting");
    Ok(())
}

/// Read exactly `buf.len()` bytes from reader.
/// Returns Ok(true) if successful, Ok(false) on EOF, Err on error.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut pos = 0;
    while pos < buf.len() {
        match reader.read(&mut buf[pos..]) {
            Ok(0) => return Ok(false), // EOF
            Ok(n) => pos += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Open a named pipe as a client.
/// `for_read`: true for reading (input pipe), false for writing (output pipe).
fn open_pipe(pipe_name: &str, for_read: bool) -> Result<File> {
    let wide_name: Vec<u16> = OsStr::new(pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let access = pipe_client_access(for_read);

    let handle = unsafe {
        CreateFileW(
            PCWSTR::from_raw(wide_name.as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION keeps the
            // server from impersonating the operator on the client handle.
            FILE_FLAGS_AND_ATTRIBUTES(0x0011_0000),
            None,
        )
    };

    handle.map(|h| unsafe { File::from_raw_handle(h.0 as _) })
        .map_err(win32_io).map_err(Into::into)
}
