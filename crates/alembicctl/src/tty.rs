//! Isolated host TTY raw-mode `termios` RAII guard and `SIGWINCH` resize watcher.
//!
//! All `unsafe` code in `alembicctl` lives strictly in this module.

use std::io;
use std::mem::MaybeUninit;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

const STDIN_FD: libc::c_int = libc::STDIN_FILENO;
const STDOUT_FD: libc::c_int = libc::STDOUT_FILENO;
const SIGWINCH_POLL_INTERVAL: Duration = Duration::from_millis(50);

static SIGWINCH_PENDING: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigwinch(_sig: libc::c_int) {
    // Async-signal-safe atomic store only.
    SIGWINCH_PENDING.store(true, Ordering::Release);
}

/// Returns true if stdin is attached to a terminal device.
pub fn is_stdin_tty() -> bool {
    // SAFETY: `isatty` takes a scalar fd only.
    unsafe { libc::isatty(STDIN_FD) == 1 }
}

/// Query current `(rows, cols)` of stdout (falling back to stdin) via `TIOCGWINSZ`.
pub fn current_winsize() -> Option<(u16, u16)> {
    for fd in [STDOUT_FD, STDIN_FD] {
        let mut ws = MaybeUninit::<libc::winsize>::zeroed();
        // SAFETY: `ws` is valid writable memory matching `struct winsize` for `TIOCGWINSZ`.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, ws.as_mut_ptr()) } == 0 {
            // SAFETY: `ioctl(TIOCGWINSZ)` returned 0, initializing `ws`.
            let ws = unsafe { ws.assume_init() };
            if ws.ws_row > 0 && ws.ws_col > 0 {
                return Some((ws.ws_row, ws.ws_col));
            }
        }
    }
    None
}

/// RAII guard switching host stdin into raw mode and unconditionally restoring `termios` on drop.
pub struct RawModeGuard {
    fd: libc::c_int,
    orig: libc::termios,
}

impl RawModeGuard {
    pub fn enter() -> io::Result<Self> {
        let mut orig = MaybeUninit::<libc::termios>::zeroed();
        // SAFETY: `orig` is valid writable memory for `tcgetattr`.
        if unsafe { libc::tcgetattr(STDIN_FD, orig.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `tcgetattr` succeeded, initializing `orig`.
        let orig = unsafe { orig.assume_init() };
        let mut raw = orig;
        // SAFETY: `raw` is a valid initialized `libc::termios`.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: Applying initialized raw `termios` to `STDIN_FD`.
        if unsafe { libc::tcsetattr(STDIN_FD, libc::TCSANOW, &raw) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd: STDIN_FD, orig })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        // SAFETY: Restoring the previously captured initialized `termios` struct.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

/// RAII watcher installing a `SIGWINCH` handler and pushing changed `(rows, cols)` to `tx`.
pub struct SigwinchWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    prev_action: libc::sigaction,
}

impl SigwinchWatcher {
    pub fn start(tx: mpsc::Sender<(u16, u16)>, initial: Option<(u16, u16)>) -> io::Result<Self> {
        SIGWINCH_PENDING.store(false, Ordering::Release);
        let mut sa: libc::sigaction = unsafe { MaybeUninit::zeroed().assume_init() };
        sa.sa_sigaction = on_sigwinch as *const () as usize;
        // SAFETY: `sigemptyset` initializes `sa.sa_mask`.
        unsafe { libc::sigemptyset(&mut sa.sa_mask) };
        sa.sa_flags = libc::SA_RESTART;

        let mut prev_action: libc::sigaction = unsafe { MaybeUninit::zeroed().assume_init() };
        // SAFETY: Installing an async-signal-safe `SIGWINCH` handler and saving the previous action.
        if unsafe { libc::sigaction(libc::SIGWINCH, &sa, &mut prev_action) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut last = initial;
            while !stop_bg.load(Ordering::Acquire) {
                if SIGWINCH_PENDING.swap(false, Ordering::AcqRel)
                    && let Some(sz) = current_winsize()
                    && last != Some(sz)
                {
                    last = Some(sz);
                    if tx.send(sz).is_err() {
                        break;
                    }
                }
                thread::sleep(SIGWINCH_POLL_INTERVAL);
            }
        });

        Ok(Self {
            stop,
            handle: Some(handle),
            prev_action,
        })
    }
}

impl Drop for SigwinchWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        // SAFETY: Restoring the previously saved `SIGWINCH` handler.
        unsafe {
            let _ = libc::sigaction(libc::SIGWINCH, &self.prev_action, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_mode_enter_fails_gracefully_when_stdin_is_not_a_tty() {
        if !is_stdin_tty() {
            assert!(RawModeGuard::enter().is_err());
        }
    }
}
