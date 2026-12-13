//! Windows (ticket 08): a headless run or file move acts as the console user, never as SYSTEM.
//!
//! An installed Target's server runs as SYSTEM. It borrows the console user's token the way the
//! terminal does (`platform::get_user_token` of the active console session): a run starts with
//! CreateProcessAsUserW in that user's own environment and profile folder, and a file move's thread
//! impersonates them. With nobody logged in there is no token and the caller refuses. A server that
//! isn't SYSTEM (a copy a person started) already is its user and acts as itself.
//!
//! A run starts suspended inside a Job object, so a timeout ends everything it started, even a
//! child whose parent is gone.

use std::{
    ffi::{c_void, OsStr, OsString},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::ExitStatusExt,
    },
    path::PathBuf,
    process::ExitStatus,
    sync::Arc,
};

use ::windows::{
    core::{PCWSTR, PWSTR},
    Win32::{
        Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT},
        Security::{ImpersonateLoggedOnUser, RevertToSelf},
        System::{
            Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
            Pipes::CreatePipe,
            Threading::{
                CreateProcessAsUserW, CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
                InitializeProcThreadAttributeList, ResumeThread, UpdateProcThreadAttribute,
                WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
                EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
                PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES,
                STARTUPINFOEXW,
            },
        },
    },
};

mod command_line;
use command_line::{command_line, find};

/// Whose rights a run or a file move has.
pub enum User {
    /// This server isn't SYSTEM: it already is the user.
    Myself,
    /// SYSTEM's server, for the console user: their token.
    Console(OwnedHandle),
}

/// Who a headless run or file move acts as; None when nobody is logged in at the console, so
/// SYSTEM's server has no one to act as (it never acts as itself).
pub fn console_user() -> Option<User> {
    if !crate::platform::is_root() {
        return Some(User::Myself);
    }
    let session = crate::platform::get_current_session_id(true);
    if session == u32::MAX {
        return None;
    }
    let token = crate::platform::get_user_token(session, true);
    if token.is_null() {
        return None;
    }
    Some(User::Console(unsafe { OwnedHandle::from_raw_handle(token as RawHandle) }))
}

/// A started run: its pipes, and its Job for the kill.
pub struct Child {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    /// The cmd.exe line a script ran as, for the Command log.
    pub ran: Option<String>,
    process: OwnedHandle,
    job: Arc<OwnedHandle>,
}

impl Child {
    /// Ends the run and everything it started.
    pub fn killer(&self) -> impl FnOnce() + Send + 'static {
        let job = self.job.clone();
        move || unsafe {
            TerminateJobObject(job.as_raw_handle(), 1);
        }
    }

    pub fn wait(&self) -> io::Result<ExitStatus> {
        let mut code = 0u32;
        unsafe {
            WaitForSingleObject(handle(&self.process), INFINITE);
            GetExitCodeProcess(handle(&self.process), &mut code)?;
        }
        Ok(ExitStatus::from_raw(code))
    }
}

/// Starts `program args` as `user` with piped stdout and stderr (and stdin: a pipe that is closed
/// at once unless `stdin`). `program` is found on that user's PATH as `program.exe` (or .com, .cmd,
/// .bat; a script runs through cmd.exe). The console user's run gets their own environment and
/// starts in their profile folder.
pub fn spawn(user: &User, program: &str, args: &[String], stdin: bool) -> io::Result<Child> {
    let env = match user {
        User::Console(token) => Some(Environment::of(token)?),
        User::Myself => None,
    };
    let var = |name: &str| match &env {
        Some(env) => env.get(name),
        None => std::env::var_os(name),
    };
    let home = env.as_ref().and_then(|e| e.get("USERPROFILE")).map(PathBuf::from);
    let exe = find(program, var("PATH"), home.as_deref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "program not found"))?;
    let (app, line) = command_line(&exe, args, var("ComSpec"))?;
    let ran = (app != exe.as_os_str()).then(|| line.to_string_lossy().into_owned());
    let (app, mut line) = (wide(app), wide(line));
    let (stdin_ours, stdin_theirs) = pipe(true)?;
    let (stdout_ours, stdout_theirs) = pipe(false)?;
    let (stderr_ours, stderr_theirs) = pipe(false)?;
    let theirs = [stdin_theirs, stdout_theirs, stderr_theirs];
    let inherited = theirs.each_ref().map(handle);
    let mut attributes = HandleList::new(&inherited)?;
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = inherited[0];
    si.StartupInfo.hStdOutput = inherited[1];
    si.StartupInfo.hStdError = inherited[2];
    si.lpAttributeList = attributes.list();
    let mut desktop = wide("winsta0\\default");
    let flags = CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    let job = new_job()?;
    let mut pi = PROCESS_INFORMATION::default();
    // Inheritable only for the CreateProcess call, closed right after it: a process the server
    // starts elsewhere meanwhile (std's Command inherits every inheritable handle) never gets them.
    for h in &theirs {
        unsafe { SetHandleInformation(handle(h), HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)? };
    }
    let created = match (user, &env) {
        (User::Console(token), Some(env)) => {
            // Their interactive desktop: a session-0 caller's own one isn't in their session.
            si.StartupInfo.lpDesktop = PWSTR(desktop.as_mut_ptr());
            let cwd = home.as_deref().map(|h| wide(h.as_os_str()));
            unsafe {
                CreateProcessAsUserW(
                    Some(handle(token)),
                    PCWSTR(app.as_ptr()),
                    Some(PWSTR(line.as_mut_ptr())),
                    None,
                    None,
                    true,
                    flags,
                    Some(env.block as *const c_void),
                    cwd.as_ref().map_or(PCWSTR::null(), |c| PCWSTR(c.as_ptr())),
                    &si.StartupInfo,
                    &mut pi,
                )
            }
        }
        _ => unsafe {
            CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(line.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                None,
                PCWSTR::null(),
                &si.StartupInfo,
                &mut pi,
            )
        },
    };
    drop(theirs);
    created?;
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess.0) };
    let thread = unsafe { OwnedHandle::from_raw_handle(pi.hThread.0) };
    let started = unsafe {
        AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) != 0
            && ResumeThread(handle(&thread)) != u32::MAX
    };
    if !started {
        let err = io::Error::last_os_error();
        // Still suspended, and maybe outside the Job: end it directly.
        unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        return Err(err);
    }
    Ok(Child {
        stdin: stdin.then_some(stdin_ours),
        stdout: Some(stdout_ours),
        stderr: Some(stderr_ours),
        ran,
        process,
        job: Arc::new(job),
    })
}

/// This thread acts as a user until dropped; `home` is their profile folder (`~`).
pub struct ActingAs {
    pub home: PathBuf,
    impersonating: bool,
}

impl Drop for ActingAs {
    fn drop(&mut self) {
        if !self.impersonating {
            return;
        }
        if let Err(err) = unsafe { RevertToSelf() } {
            // This thread must never do anything more with the user's token: it ends here.
            hbb_common::log::error!("headless: can't stop acting as the user: {err}");
            panic!("headless: can't stop acting as the user: {err}");
        }
    }
}

/// Makes the calling thread's file access `user`'s.
pub fn act_as(user: &User) -> io::Result<ActingAs> {
    match user {
        User::Myself => Ok(ActingAs {
            home: hbb_common::config::Config::get_home(),
            impersonating: false,
        }),
        User::Console(token) => {
            let home = Environment::of(token)?
                .get("USERPROFILE")
                .map(PathBuf::from)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the user has no profile folder"))?;
            unsafe { ImpersonateLoggedOnUser(handle(token))? };
            Ok(ActingAs {
                home,
                impersonating: true,
            })
        }
    }
}

/// Runs `f` on a thread of its own: as the server itself, whatever the caller is impersonating.
pub fn as_server<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
    std::thread::spawn(f).join().ok()
}

fn handle(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// A pipe for the child: (ours, theirs), neither inheritable yet (see [`spawn`]).
fn pipe(child_reads: bool) -> io::Result<(File, OwnedHandle)> {
    let (mut read, mut write) = (HANDLE::default(), HANDLE::default());
    unsafe { CreatePipe(&mut read, &mut write, None, 0)? };
    let (read, write) = unsafe { (OwnedHandle::from_raw_handle(read.0), OwnedHandle::from_raw_handle(write.0)) };
    let (ours, theirs) = if child_reads { (write, read) } else { (read, write) };
    Ok((File::from(ours), theirs))
}

/// The only handles the child inherits: its three pipe ends (another thread's inheritable handles
/// stay out of it).
struct HandleList {
    buf: Vec<usize>,
}

impl HandleList {
    fn new(handles: &[HANDLE; 3]) -> io::Result<Self> {
        let mut size = 0;
        unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size).ok() };
        let mut list = Self {
            buf: vec![0; size.div_ceil(std::mem::size_of::<usize>())],
        };
        if let Err(err) = unsafe { InitializeProcThreadAttributeList(Some(list.list()), 1, None, &mut size) } {
            list.buf.clear(); // nothing for Drop to delete
            return Err(err.into());
        }
        unsafe {
            UpdateProcThreadAttribute(
                list.list(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(handles.as_ptr() as *const c_void),
                std::mem::size_of_val(handles),
                None,
                None,
            )?
        };
        Ok(list)
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buf.as_mut_ptr() as *mut c_void)
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            unsafe { DeleteProcThreadAttributeList(self.list()) };
        }
    }
}

/// A user's own environment, as a fresh logon of theirs gets it (not the server's).
struct Environment {
    block: *mut c_void,
}

impl Environment {
    fn of(token: &OwnedHandle) -> io::Result<Self> {
        let mut block = std::ptr::null_mut();
        unsafe { CreateEnvironmentBlock(&mut block, Some(handle(token)), false)? };
        Ok(Self { block })
    }

    /// `name`'s value (any case): the block is `NAME=value\0` entries, then one more `\0`.
    fn get(&self, name: &str) -> Option<OsString> {
        let mut entry = self.block as *const u16;
        loop {
            let len = (0..).take_while(|&i| unsafe { *entry.add(i) } != 0).count();
            if len == 0 {
                return None;
            }
            let text = unsafe { std::slice::from_raw_parts(entry, len) };
            // A name may start with '=' (`=C:=C:\`): its '=' is the first after that.
            if let Some(eq) = text.iter().skip(1).position(|&c| c == u16::from(b'=')) {
                let (key, value) = text.split_at(eq + 1);
                if String::from_utf16_lossy(key).eq_ignore_ascii_case(name) {
                    return Some(OsString::from_wide(&value[1..]));
                }
            }
            entry = unsafe { entry.add(len + 1) };
        }
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        unsafe { DestroyEnvironmentBlock(self.block).ok() };
    }
}

/// A new Job object. Closing it leaves what still runs alone (a run's background child lives on, as
/// on a Mac); only [`Child::killer`] ends them.
fn new_job() -> io::Result<OwnedHandle> {
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(job) })
}

// The `windows` crate here is built without its JobObjects feature; a run needs only these.
#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> RawHandle;
    fn AssignProcessToJobObject(job: RawHandle, process: RawHandle) -> i32;
    fn TerminateJobObject(job: RawHandle, exit_code: u32) -> i32;
    fn TerminateProcess(process: RawHandle, exit_code: u32) -> i32;
}
