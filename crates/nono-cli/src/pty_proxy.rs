//! PTY proxy for detachable sandboxed sessions.
//!
//! The supervisor interposes a PTY between the real terminal and the sandboxed
//! child process. This enables:
//! - `nono detach`: detach from the terminal while the child keeps running
//! - `nono attach`: reattach from any terminal
//!
//! Architecture:
//! ```text
//!   real terminal <---> supervisor (PTY proxy) <---> PTY master/slave <---> child
//!                       |
//!                       +--- attach socket (~/.nono/sessions/{id}.sock)
//! ```
//!
//! The attach socket allows `nono attach` to connect from a different terminal.
//! The supervisor proxies I/O between whoever is connected and the PTY master.

use nix::libc;
use nix::pty::{OpenptyResult, Winsize, openpty};
use nix::sys::signal::{self, SigHandler, Signal};
use nix::sys::termios::{LocalFlags, SpecialCharacterIndices, Termios, tcgetattr};
use nix::unistd::{Pid, tcgetpgrp};
use nono::{NonoError, Result};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::num::NonZeroU16;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::timeouts;

#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};

const ATTACH_HANDSHAKE_MAGIC: [u8; 4] = *b"NNOA";
const ATTACH_HANDSHAKE_LEN: usize = 8;
const RESIZE_MESSAGE_LEN: usize = 4;
const SCROLLBACK_LIMIT_BYTES: usize = 8 * 1024 * 1024;
const VT_SCROLLBACK_ROWS: usize = 10_000;
const DEFAULT_DETACH_SEQUENCE: [u8; 2] = [0x1d, b'd'];
pub(crate) const MAX_ENHANCED_KEY_SEQUENCE_LEN: usize = 32;
const ATTACH_ACK_OK: u8 = 0;
const ATTACH_ACK_BUSY: u8 = 1;
const ATTACH_ACK_DENIED: u8 = 2;
const ATTACH_REQUEST_ATTACH: u8 = 0;
const ATTACH_REQUEST_DETACH: u8 = 1;
// Composed terminal escape sequences. Each concat! block documents its
// individual CSI sequences inline so the byte-level intent is auditable
// without having to decode raw hex.
const ENTER_ALT_SCREEN: &str = "\x1b[?1049h";
const EXIT_ALT_SCREEN: &str = "\x1b[?1049l";

const ATTACH_SCREEN_ENTER_ESCAPE: &[u8] = concat!(
    "\x1b[0m",       // reset attributes
    "\x1b(B\x1b)B",  // set G0/G1 charset to ASCII
    "\x0f",          // shift-in (select G0)
    "\x1b[r",        // reset scroll region
    "\x1b[?6l",      // disable origin mode
    "\x1b[?1049h",   // enter alternate screen
    "\x1b[?25h",     // show cursor
    "\x1b[2J\x1b[H", // clear screen + cursor home
)
.as_bytes();

const TERMINAL_RESTORE_NORMAL: &[u8] = concat!(
    "\x1b[<u", // restore cursor (kitty private)
    "\x1b[>0n\x1b[>1n\x1b[>2n\x1b[>3n\x1b[>4n\x1b[>6n\x1b[>7n", // disable key reporting
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l", // disable mouse tracking
    "\x1b[?1005l\x1b[?1006l\x1b[?1015l", // disable mouse encodings
    "\x1b[?1004l", // disable focus events
    "\x1b[?2004l", // disable bracketed paste
    "\x1b[?1l", // disable application cursor keys
    "\x1b>",   // normal keypad mode
    "\x1b[?25h", // show cursor
)
.as_bytes();

const TERMINAL_RESTORE_ESCAPE: &[u8] = concat!(
    "\x1b[<u", // restore cursor (kitty private)
    "\x1b[>0n\x1b[>1n\x1b[>2n\x1b[>3n\x1b[>4n\x1b[>6n\x1b[>7n", // disable key reporting
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l", // disable mouse tracking
    "\x1b[?1005l\x1b[?1006l\x1b[?1015l", // disable mouse encodings
    "\x1b[?1004l", // disable focus events
    "\x1b[?2004l", // disable bracketed paste
    "\x1b[?1049l", // exit alternate screen
    "\x1b[?25h", // show cursor
)
.as_bytes();

const TERMINAL_RESTORE_AND_CLEAR_ESCAPE: &[u8] = concat!(
    "\x1b[<u", // restore cursor (kitty private)
    "\x1b[>0n\x1b[>1n\x1b[>2n\x1b[>3n\x1b[>4n\x1b[>6n\x1b[>7n", // disable key reporting
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l", // disable mouse tracking
    "\x1b[?1005l\x1b[?1006l\x1b[?1015l", // disable mouse encodings
    "\x1b[?1004l", // disable focus events
    "\x1b[?2004l", // disable bracketed paste
    "\x1b[?1l", // disable application cursor keys
    "\x1b>",   // normal keypad mode
    "\x1b[?1049l", // exit alternate screen
    "\x1b[?25h", // show cursor
    "\x1b[2J\x1b[H", // clear screen + cursor home
)
.as_bytes();

const CLEAR_PARENT_OUTPUT_AREA: &[u8] = b"\r\x1b[K\x1b[J";

static ATTACH_RESIZE_PIPE_READ: AtomicI32 = AtomicI32::new(-1);
static ATTACH_RESIZE_PIPE_WRITE: AtomicI32 = AtomicI32::new(-1);

/// PTY pair with the attach socket path.
pub struct PtyPair {
    /// Master side — held by the supervisor for I/O proxying.
    pub master: OwnedFd,
    /// Slave side — becomes the child's stdin/stdout/stderr.
    pub slave: OwnedFd,
}

/// State for a connected terminal client (the real terminal or an attach connection).
enum AttachedClient {
    /// Initial terminal attached to the current process.
    Terminal { read_fd: RawFd, write_fd: RawFd },
    /// Reattached client over the session Unix socket.
    Socket { fd: OwnedFd, output_open: bool },
}

enum ReadFdOutcome {
    Data(usize),
    Eof,
    Retry,
}

enum MasterProxyOutcome {
    Data,
    Closed,
    Retry,
}

/// Tracks how far the teardown drain has matched a cursor-position reply
/// (`ESC [ <params> R`). `step` returns `false` at the terminator or the first
/// byte that cannot belong to a reply, so type-ahead is left for the shell
/// rather than scanned for a stray `R`.
#[derive(Clone, Copy)]
enum CprReplyParse {
    NeedEsc,
    NeedBracket,
    InParams,
}

impl CprReplyParse {
    /// Feed one byte; returns `true` while more reply bytes may follow, `false`
    /// once the reply ends (`R`) or the byte breaks the grammar.
    fn step(&mut self, byte: u8) -> bool {
        match (*self, byte) {
            (Self::NeedEsc, 0x1b) => *self = Self::NeedBracket,
            (Self::NeedBracket, b'[') => *self = Self::InParams,
            // Parameter bytes (`<row>;<col>`) keep the reply going.
            (Self::InParams, b'0'..=b'9' | b';') => {}
            // `R` terminator, or any byte that cannot belong to a reply: stop.
            _ => return false,
        }
        true
    }
}

impl AttachedClient {
    fn terminal(read_fd: RawFd, write_fd: RawFd) -> Self {
        Self::Terminal { read_fd, write_fd }
    }

    fn socket(socket: OwnedFd) -> Self {
        Self::Socket {
            fd: socket,
            output_open: true,
        }
    }

    fn read_fd(&self) -> RawFd {
        match self {
            Self::Terminal { read_fd, .. } => *read_fd,
            Self::Socket { fd, .. } => fd.as_raw_fd(),
        }
    }

    fn write_fd(&self) -> Option<RawFd> {
        match self {
            Self::Terminal { write_fd, .. } => Some(*write_fd),
            Self::Socket { fd, output_open } => output_open.then(|| fd.as_raw_fd()),
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal { .. })
    }
}

struct PtySignalChars {
    interrupt: Option<u8>,
    quit: Option<u8>,
}

impl PtySignalChars {
    fn from_termios(termios: &Termios) -> Option<Self> {
        if !termios.local_flags.contains(LocalFlags::ISIG) {
            return None;
        }
        Some(Self {
            interrupt: enabled_control_char(termios, SpecialCharacterIndices::VINTR),
            quit: enabled_control_char(termios, SpecialCharacterIndices::VQUIT),
        })
    }
}

fn enabled_control_char(termios: &Termios, index: SpecialCharacterIndices) -> Option<u8> {
    let byte = termios.control_chars[index as usize];
    (byte != libc::_POSIX_VDISABLE).then_some(byte)
}

/// Collects terminal notifications the screen model sees (NEP-0010 §2.1).
#[derive(Default)]
struct NotificationCallbacks {
    pending: Vec<crate::terminal_capture::events::NotificationKind>,
}

impl vt100::Callbacks for NotificationCallbacks {
    fn audible_bell(&mut self, _: &mut vt100::Screen) {
        self.pending
            .push(crate::terminal_capture::events::NotificationKind::Bell);
    }

    fn unhandled_osc(&mut self, _: &mut vt100::Screen, params: &[&[u8]]) {
        use crate::terminal_capture::events::NotificationKind;
        match params {
            // OSC 9;4 is a progress report, not a notification.
            [b"9", second, ..] if *second != b"4" => self.pending.push(NotificationKind::Osc9),
            [b"9"] => self.pending.push(NotificationKind::Osc9),
            [b"777", b"notify", ..] => self.pending.push(NotificationKind::Osc777),
            _ => {}
        }
    }
}

struct ScreenState {
    modes: crate::terminal_modes::TerminalModes,
    parser: vt100::Parser<NotificationCallbacks>,
}

/// Executable of a process group's leader, or `None` when it cannot be
/// resolved. Never guessed (NEP-0010 §2.2).
fn foreground_executable(pgid: i32) -> Option<String> {
    if pgid <= 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pgid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 4096];
        // SAFETY: `buf` is a valid writable buffer of the length passed, and
        // `proc_pidpath` writes at most that many bytes.
        let len =
            unsafe { libc::proc_pidpath(pgid, buf.as_mut_ptr().cast::<libc::c_void>(), 4096) };
        if len <= 0 {
            return None;
        }
        buf.truncate(usize::try_from(len).ok()?);
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

fn nonzero_screen_dimension(value: usize) -> NonZeroU16 {
    let bounded = value.clamp(1, u16::MAX as usize) as u16;
    NonZeroU16::new(bounded).unwrap_or(NonZeroU16::MIN)
}

fn approval_frame(text: &str, (rows, cols): (u16, u16)) -> Vec<u8> {
    let mut frame = b"\x1b[?2026l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?2004l\x1b[0m\x1b[r\x1b[?6l\x1b[2J\x1b[H\x1b[?25l".to_vec();
    // Clip styled rows through the existing VT parser, including wide Unicode,
    // so long paths cannot wrap over the status or scroll the heading away.
    let mut lines: Vec<_> = text.lines().collect();
    if lines.len() > usize::from(rows) {
        lines.retain(|line| !line.trim().is_empty());
        if lines.len() > usize::from(rows) && rows > 1 {
            let footer = lines.last().copied();
            lines.truncate(usize::from(rows) - 1);
            lines.extend(footer);
        }
    }
    for (index, line) in lines.into_iter().take(usize::from(rows)).enumerate() {
        let width = line.chars().count().saturating_mul(2).saturating_add(1);
        let mut row = ScreenState::new(1, width);
        row.apply_bytes(line.as_bytes());
        frame.extend_from_slice(format!("\x1b[{};1H", index + 1).as_bytes());
        if let Some(line) = row.parser.screen().rows_formatted(0, cols).next() {
            frame.extend_from_slice(line.as_bytes());
        }
    }
    frame
}

impl ScreenState {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            modes: crate::terminal_modes::TerminalModes::new(nonzero_screen_dimension(rows).get()),
            parser: vt100::Parser::new_with_callbacks(
                nonzero_screen_dimension(rows),
                nonzero_screen_dimension(cols),
                VT_SCROLLBACK_ROWS,
                NotificationCallbacks::default(),
            ),
        }
    }

    fn resize(&mut self, rows: usize, cols: usize) {
        self.modes.resize(nonzero_screen_dimension(rows).get());
        self.parser.screen_mut().set_size(
            nonzero_screen_dimension(rows),
            nonzero_screen_dimension(cols),
        );
    }

    fn apply_bytes(&mut self, bytes: &[u8]) {
        self.modes.observe(bytes);
        self.parser.process(bytes);
    }

    fn render(&self) -> Vec<u8> {
        self.parser.screen().state_formatted().into_bytes()
    }

    fn take_notifications(&mut self) -> Vec<crate::terminal_capture::events::NotificationKind> {
        std::mem::take(&mut self.parser.callbacks_mut().pending)
    }

    fn render_plaintext(&self) -> String {
        self.parser.screen().contents()
    }

    fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (rows.get(), cols.get())
    }

    fn cursor_position(&self) -> (u16, u16) {
        self.parser.screen().cursor_position()
    }

    fn alternate_screen_active(&self) -> bool {
        self.parser.screen().alternate_screen()
    }
}

/// The running PTY proxy state managed by the supervisor.
pub struct PtyProxy {
    /// PTY master fd
    master: OwnedFd,
    /// Session identifier for updating registry state on detach.
    session_id: String,
    /// Attach socket for `nono attach`
    attach_listener: UnixListener,
    /// Path to the attach socket (for cleanup)
    attach_path: PathBuf,
    /// Currently attached client (None when detached)
    client: Option<AttachedClient>,
    /// Resize updates from a reattached terminal client.
    resize_notifier: Option<UnixDatagram>,
    /// Saved terminal settings (restored on detach)
    pub(crate) saved_termios: Option<nix::sys::termios::Termios>,
    /// Recent PTY output replayed to newly attached clients.
    scrollback: VecDeque<u8>,
    /// Last visible screen state for attach restoration.
    screen: ScreenState,
    approval_view: crate::approval_status::ApprovalView,
    show_approval_view: bool,
    /// Configured in-band detach byte sequence.
    detach_sequence: Vec<u8>,
    /// Number of bytes currently matched against `detach_sequence`.
    pending_detach_match_len: usize,
    /// Buffered enhanced key report bytes for the current detach key.
    pending_detach_escape: Vec<u8>,
    /// Input we still owe the child, even if the user detaches. After a short
    /// write, everything before `written` has been delivered and erased.
    input: Zeroizing<Vec<u8>>,
    written: usize,
    /// In-band detach requested from the attached client.
    detach_requested: bool,
    /// Ctrl-Z suspension requested from a terminal client.
    suspension_requested: bool,
    /// Foreground group sampled for an interrupt byte the PTY accepted.
    interrupt_requested: Option<Pid>,
    /// A quit byte, recorded and forwarded on exactly the same terms as
    /// `interrupt_requested`.
    quit_requested: Option<Pid>,
    /// Session terminal capture (NEP-0010), when recording is on.
    capture: Option<crate::terminal_capture::TerminalCapture>,
    /// Label for input from the current client: `local` or `attach:<n>`.
    client_label: String,
    /// Number of socket clients accepted, for `attach:<n>` labels.
    attach_count: u64,
    /// Set once a required recording failure has asked to stop the session.
    capture_stop_requested: bool,
}

/// Open a PTY pair, inheriting the current terminal's window size.
pub fn open_pty() -> Result<PtyPair> {
    // Get current terminal window size if available
    let winsize = get_terminal_winsize();

    let OpenptyResult { master, slave } = openpty(winsize.as_ref(), None)
        .map_err(|e| NonoError::SandboxInit(format!("openpty() failed: {}", e)))?;

    // Nono must be able to read the child's output while its input queue is
    // full. Leave the child's end blocking so programs see an ordinary terminal.
    if !set_nonblocking(master.as_raw_fd()) {
        return Err(NonoError::SandboxInit(format!(
            "could not set PTY master nonblocking: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(PtyPair { master, slave })
}

/// Write a message to stderr and abort the child process.
///
/// Async-signal-safe: only uses raw `write(2)` and `_exit(2)`.
fn child_setup_pty_fatal(message: &[u8]) -> ! {
    // SAFETY: message slice pointer is valid for its length; write(2) and
    // _exit(2) are async-signal-safe and cannot cause memory unsafety.
    unsafe {
        let _ = libc::write(
            libc::STDERR_FILENO,
            message.as_ptr().cast::<libc::c_void>(),
            message.len(),
        );
        libc::_exit(126);
    }
}

/// Set up the slave PTY as the child's controlling terminal.
///
/// Must be called in the child after fork, before exec.
///
/// # Safety
/// Must be called in a freshly-forked child process. `slave_fd` must be a
/// valid open file descriptor for the slave side of a PTY pair.
pub unsafe fn setup_child_pty(slave_fd: RawFd) {
    if nix::unistd::setsid().is_err() {
        child_setup_pty_fatal(b"nono: setsid() failed while configuring child PTY\n");
    }

    // SAFETY: post-fork child; slave_fd is valid per caller contract.
    // ioctl/dup2/close operate on raw fd integers — nix's IO-safe wrappers
    // require AsFd/OwnedFd which aren't available for STDIN_FILENO et al.
    unsafe {
        if libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) < 0 {
            child_setup_pty_fatal(b"nono: ioctl(TIOCSCTTY) failed while configuring child PTY\n");
        }

        if libc::dup2(slave_fd, libc::STDIN_FILENO) < 0 {
            child_setup_pty_fatal(b"nono: dup2(stdin) failed while configuring child PTY\n");
        }
        if libc::dup2(slave_fd, libc::STDOUT_FILENO) < 0 {
            child_setup_pty_fatal(b"nono: dup2(stdout) failed while configuring child PTY\n");
        }
        if libc::dup2(slave_fd, libc::STDERR_FILENO) < 0 {
            child_setup_pty_fatal(b"nono: dup2(stderr) failed while configuring child PTY\n");
        }

        if slave_fd > 2 {
            libc::close(slave_fd);
        }
    }
}

/// Get the current terminal window size, if available.
pub(crate) fn get_terminal_winsize() -> Option<Winsize> {
    let mut ws: Winsize = unsafe { std::mem::zeroed() };
    // SAFETY: ioctl with TIOCGWINSZ reads window size into ws
    let ret = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
    if ret == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        Some(ws)
    } else {
        None
    }
}

impl PtyProxy {
    /// Create a new PTY proxy with an attach socket.
    pub fn new(
        master: OwnedFd,
        session_id: &str,
        attach_initial_client: bool,
        detach_sequence: Option<&[u8]>,
        show_approval_view: bool,
    ) -> Result<Self> {
        let attach_path = crate::session::session_socket_path(session_id)?;
        remove_stale_attach_socket(&attach_path)?;
        let bind_path = crate::session::session_socket_bind_path(session_id)?;
        let attach_listener = bind_attach_listener(&bind_path, &attach_path)?;
        attach_listener.set_nonblocking(true).map_err(|e| {
            NonoError::SandboxInit(format!("Failed to set attach socket nonblocking: {}", e))
        })?;

        let winsize = current_winsize(master.as_raw_fd()).unwrap_or(Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });

        let (saved_termios, client) = if attach_initial_client {
            (
                set_terminal_raw(),
                Some(AttachedClient::terminal(
                    libc::STDIN_FILENO,
                    libc::STDOUT_FILENO,
                )),
            )
        } else {
            (None, None)
        };

        Ok(Self {
            master,
            session_id: session_id.to_string(),
            attach_listener,
            attach_path,
            client,
            resize_notifier: None,
            saved_termios,
            scrollback: VecDeque::with_capacity(SCROLLBACK_LIMIT_BYTES.min(64 * 1024)),
            screen: ScreenState::new(winsize.ws_row as usize, winsize.ws_col as usize),
            approval_view: crate::approval_status::ApprovalView::default(),
            show_approval_view,
            detach_sequence: detach_sequence
                .filter(|sequence| !sequence.is_empty())
                .map_or_else(|| DEFAULT_DETACH_SEQUENCE.to_vec(), ToOwned::to_owned),
            pending_detach_match_len: 0,
            pending_detach_escape: Vec::new(),
            input: Default::default(),
            written: 0,
            detach_requested: false,
            suspension_requested: false,
            interrupt_requested: None,
            quit_requested: None,
            capture: None,
            client_label: "local".to_string(),
            attach_count: 0,
            capture_stop_requested: false,
        })
    }

    /// Detach the current client.
    ///
    /// Restores terminal settings and drops the client connection.
    pub fn detach(&mut self) -> bool {
        self.hide_approval_view();
        self.approval_view = crate::approval_status::ApprovalView::default();
        let mut detached_terminal = false;
        let mut detached_client_kind = None;
        if let Some(client) = self.client.take() {
            detached_client_kind = Some(if client.is_terminal() {
                "terminal"
            } else {
                "socket"
            });
            if let Some(capture) = self.capture.as_mut() {
                capture.lifecycle(crate::terminal_capture::events::Lifecycle::ClientDetached {
                    client: self.client_label.clone(),
                });
            }
            if client.is_terminal() {
                detached_terminal = true;
                self.restore_terminal();
            }
        }
        self.resize_notifier = None;
        self.pending_detach_match_len = 0;
        self.pending_detach_escape.clear();
        self.detach_requested = false;
        self.suspension_requested = false;
        self.persist_attachment_state(crate::session::SessionAttachment::Detached);
        match detached_client_kind {
            Some(kind) => info!(
                "PTY proxy detached {kind} client for session {}",
                self.session_id
            ),
            None => debug!(
                "PTY proxy detach requested with no active client for session {}",
                self.session_id
            ),
        }
        detached_terminal
    }

    /// Release the local terminal for a final supervisor-owned prompt.
    ///
    /// This leaves the attach screen, restores cooked terminal mode, and
    /// drops the terminal client so later teardown does not redraw or clear it.
    pub fn release_terminal_for_prompt(&mut self) -> bool {
        self.hide_approval_view();
        let had_terminal_client = self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal);
        if !had_terminal_client {
            return false;
        }

        let in_alt_screen = self.screen.alternate_screen_active();
        leave_attach_screen(in_alt_screen);
        // Swallow a late cursor-position reply (`ESC[<row>;<col>R`) that an
        // exiting TUI's `ESC[6n` query leaves in the input queue; otherwise it
        // is handed to the shell and pasted into the next prompt (e.g. `3;1R`).
        // Done here, still in raw mode, on the final teardown path only —
        // `restore_terminal()` stays non-draining so the suspend/resume and
        // temporary-prompt paths preserve type-ahead.
        discard_late_terminal_input(libc::STDIN_FILENO, timeouts::TERMINAL_QUERY_REPLY_TIMEOUT);
        self.restore_terminal();
        // If the child's last output had no trailing newline, `\r\x1b[K` inside
        // `prepare_parent_output_area` would erase it.  Emit a newline first so
        // the child's output is preserved.  Skip in alt-screen: the terminal
        // restores the normal-screen cursor on exit, making the column moot.
        if !in_alt_screen {
            let (_row, col) = self.screen.cursor_position();
            if col > 0 {
                let _ = write_all_fd(libc::STDOUT_FILENO, b"\n");
            }
        }
        prepare_parent_output_area();
        self.client = None;
        self.resize_notifier = None;
        self.pending_detach_match_len = 0;
        self.pending_detach_escape.clear();
        self.detach_requested = false;
        self.suspension_requested = false;
        self.persist_attachment_state(crate::session::SessionAttachment::Detached);
        true
    }

    /// Whether the child process is currently using the alternate screen buffer.
    /// True while a terminal or socket client is attached.
    pub(crate) fn has_client(&self) -> bool {
        self.client.is_some()
    }

    pub fn in_alt_screen(&self) -> bool {
        self.screen.alternate_screen_active()
    }

    /// Before suspending, if the child is in the alternate screen buffer, exit
    /// it so the shell's "[1]+ Stopped" prompt shows on the normal screen. Use
    /// the clearing restore (same as detach) so the normal screen starts clean:
    /// without the clear, the cursor lands at a stale position in the normal
    /// buffer and the shell prompt mixes with leftover lines, drift that
    /// accumulates across repeated Ctrl-Z/fg cycles.
    pub(crate) fn leave_screen_for_suspension(&mut self) {
        self.hide_approval_view();
        if self.screen.alternate_screen_active() {
            let _ = write_all_fd(libc::STDOUT_FILENO, terminal_restore_escape(true));
            drain_terminal_output(libc::STDOUT_FILENO);
        }
    }

    /// On resume, re-enter the alternate screen and repaint it from nono's
    /// captured screen state. Emitting only the alt-screen-enter sequence leaves
    /// a blank buffer that TUIs which ignore SIGWINCH (e.g. opencode/opentui)
    /// never repaint. Instead we reconstruct the screen the same way a
    /// re-attaching client does: alt-screen enter + a full vt100 repaint of the
    /// current contents (`ScreenState::render` -> `state_formatted`).
    pub(crate) fn reenter_screen_for_resume(&self) {
        if self.screen.alternate_screen_active() {
            let _ = write_all_fd(libc::STDOUT_FILENO, ATTACH_SCREEN_ENTER_ESCAPE);
            let _ = write_all_fd(libc::STDOUT_FILENO, &self.scrollback_snapshot());
            drain_terminal_output(libc::STDOUT_FILENO);
        }
    }

    /// Shut down the attach listener so no new connections can be accepted.
    ///
    /// Removes the socket file. This prevents the kernel from accepting new
    /// connections after the supervisor loop has exited but before the
    /// `PtyProxy` is dropped — the window that causes "Broken pipe" errors on attach.
    pub fn shutdown_attach_listener(&mut self) {
        let _ = std::fs::remove_file(&self.attach_path);
    }

    /// Accept an attach connection.
    ///
    /// Returns true if a client was attached.
    pub fn try_accept(&mut self) -> bool {
        match self.attach_listener.accept() {
            Ok((mut stream, _addr)) => {
                if let Err(e) = stream.set_nonblocking(false) {
                    debug!(
                        "PTY proxy: failed to set accepted attach stream blocking: {}",
                        e
                    );
                    let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                    return false;
                }

                if let Err(e) = authenticate_attach_peer(stream.as_raw_fd()) {
                    warn!(
                        "PTY proxy: rejected unauthorized attach for {}: {}",
                        self.session_id, e
                    );
                    let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                    return false;
                }

                let _ = stream.set_read_timeout(Some(timeouts::ATTACH_SOCKET_READ_TIMEOUT));
                let mut request_kind = [0u8; 1];
                match stream.read_exact(&mut request_kind) {
                    Ok(()) => {}
                    Err(e) => {
                        debug!("PTY proxy: failed to read attach request kind: {}", e);
                        let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                        return false;
                    }
                }

                match request_kind[0] {
                    ATTACH_REQUEST_ATTACH => {
                        // A full PTY pauses reads from the old client, including EOF.
                        // Allow a replacement once the old socket has no more input.
                        if !self.input.is_empty()
                            && let Some(AttachedClient::Socket { fd, .. }) = &self.client
                        {
                            let peek = socket2::SockRef::from(fd).recv_with_flags(
                                &mut [std::mem::MaybeUninit::uninit()],
                                libc::MSG_PEEK | libc::MSG_DONTWAIT,
                            );
                            let disconnected = match peek {
                                Ok(n) => n == 0,
                                Err(err) => is_socket_disconnect(&err),
                            };
                            if disconnected {
                                self.detach();
                            }
                        }
                        if self.client.is_some() {
                            let _ = stream.write_all(&[ATTACH_ACK_BUSY]);
                            debug!("PTY proxy: rejected attach while another client is active");
                            return false;
                        }

                        let mut handshake = [0u8; ATTACH_HANDSHAKE_LEN];
                        match stream.read_exact(&mut handshake) {
                            Ok(()) => {
                                if let Some(winsize) = decode_attach_handshake(&handshake) {
                                    let _ = self.apply_winsize(&winsize);
                                } else {
                                    debug!("PTY proxy: invalid attach handshake");
                                    let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                                    return false;
                                }
                            }
                            Err(e) => {
                                debug!("PTY proxy: failed to read attach handshake: {}", e);
                                let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                                return false;
                            }
                        }
                    }
                    ATTACH_REQUEST_DETACH => {
                        let in_alt = self.screen.alternate_screen_active();
                        let detached_terminal = self.detach();
                        if detached_terminal {
                            write_detach_terminal_reset(libc::STDOUT_FILENO, in_alt);
                            write_detach_notice(libc::STDERR_FILENO);
                        }
                        let _ = stream.write_all(&[ATTACH_ACK_OK]);
                        info!(
                            "PTY detach requested via attach control socket for session {}",
                            self.session_id
                        );
                        return false;
                    }
                    other => {
                        debug!("PTY proxy: invalid attach request kind: {}", other);
                        let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                        return false;
                    }
                }
                let _ = stream.set_read_timeout(None);

                let (supervisor_resize, client_resize) = match UnixDatagram::pair() {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!("PTY proxy: failed to create resize channel: {}", e);
                        let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                        return false;
                    }
                };
                if !set_nonblocking(supervisor_resize.as_raw_fd()) {
                    debug!("PTY proxy: failed to set resize channel nonblocking");
                    let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                    return false;
                }

                // Acknowledge the attach first so the client can proceed into
                // its proxy loop, then pass the resize channel fd, then replay
                // buffered PTY output to rebuild the terminal view before live
                // traffic resumes.
                let _ = stream.write_all(&[ATTACH_ACK_OK]);
                if send_fd_over_stream(&stream, client_resize.as_raw_fd()).is_err() {
                    debug!("PTY proxy: failed to send resize fd to attached client");
                    let _ = stream.write_all(&[ATTACH_ACK_DENIED]);
                    return false;
                }
                self.write_debug_capture();
                let replay = self.attach_replay_bytes();
                let (rows, cols) = self.screen.size();
                let (cursor_row, cursor_col) = self.screen.cursor_position();
                info!(
                    "PTY proxy preparing attach replay for session {}: replay_bytes={}, scrollback_bytes={}, alt_screen={}, rows={}, cols={}, cursor_row={}, cursor_col={}",
                    self.session_id,
                    replay.len(),
                    self.scrollback.len(),
                    self.screen.alternate_screen_active(),
                    rows,
                    cols,
                    cursor_row,
                    cursor_col
                );
                if !replay.is_empty() && stream.write_all(&replay).is_err() {
                    debug!("PTY proxy: failed to replay scrollback to attached client");
                }

                if let Err(e) = stream.set_nonblocking(true) {
                    debug!(
                        "PTY proxy: failed to set attached client socket nonblocking: {}",
                        e
                    );
                    return false;
                }

                let socket_fd = stream.into_raw_fd();
                // SAFETY: `socket_fd` came from `UnixStream::into_raw_fd`, so
                // ownership is transferred exactly once into `OwnedFd`.
                let socket = unsafe { OwnedFd::from_raw_fd(socket_fd) };
                self.client = Some(AttachedClient::socket(socket));
                self.resize_notifier = Some(supervisor_resize);
                self.attach_count = self.attach_count.saturating_add(1);
                self.client_label = format!("attach:{}", self.attach_count);
                if let Some(capture) = self.capture.as_mut() {
                    capture.lifecycle(crate::terminal_capture::events::Lifecycle::ClientAttached {
                        client: self.client_label.clone(),
                    });
                }
                self.persist_attachment_state(crate::session::SessionAttachment::Attached);
                info!(
                    "PTY proxy attached socket client for session {}",
                    self.session_id
                );
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(e) => {
                debug!("PTY proxy: accept error: {}", e);
                false
            }
        }
    }

    /// Poll the master, input source, attach listener and resize channel in that order.
    pub(crate) fn poll_fds(proxy: Option<&Self>) -> [libc::pollfd; 4] {
        let mut fds = [libc::pollfd {
            fd: -1,
            events: libc::POLLIN,
            revents: 0,
        }; 4];
        if let Some(pty) = proxy {
            fds[0].fd = pty.master.as_raw_fd();
            // If the child stops reading halfway through a paste, keep just the
            // batch we already have. Remembering the first unwritten byte lets
            // us resume in order. Reading ahead would only leave Nono holding
            // more of the user's input in memory.
            if pty.input.is_empty() {
                fds[1].fd = pty.client.as_ref().map_or(-1, AttachedClient::read_fd);
            } else {
                // If the client disconnects now, poll will keep waking up to
                // report that hangup, even with events=0. A negative fd lets
                // poll ignore the connection until we're ready to read again.
                fds[0].events |= libc::POLLOUT;
            }
            fds[2].fd = pty.attach_listener.as_raw_fd();
            fds[3].fd = pty.resize_notifier.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        }
        fds
    }

    /// Borrow the PTY master fd for ioctl operations (e.g. tcgetpgrp).
    pub(crate) fn master_fd(&self) -> &OwnedFd {
        &self.master
    }

    /// Proxy data from the PTY master to the attached client (child -> user).
    ///
    /// Returns false if the PTY master became unavailable.
    #[must_use = "false indicates the PTY master is no longer usable"]
    pub fn proxy_master_to_client(&mut self) -> bool {
        !matches!(
            self.proxy_master_to_client_once(),
            MasterProxyOutcome::Closed
        )
    }

    fn proxy_master_to_client_once(&mut self) -> MasterProxyOutcome {
        // Read one 4 KiB chunk per turn so the user can still type or detach
        // while the child prints continuously. Larger chunks and extra reads
        // per turn didn't consistently improve scrolling throughput.
        let mut buf = [0u8; 4096];
        let n = match read_fd_once(self.master.as_raw_fd(), &mut buf) {
            Ok(ReadFdOutcome::Data(n)) => n,
            Ok(ReadFdOutcome::Eof) => return MasterProxyOutcome::Closed,
            Ok(ReadFdOutcome::Retry) => return MasterProxyOutcome::Retry,
            Err(err) => {
                debug!("PTY proxy: failed reading PTY master: {}", err);
                return MasterProxyOutcome::Closed;
            }
        };

        self.record_output(&buf[..n]);

        // Writing directly to the display means a stalled display can hold up
        // this loop. A second queue would need a size limit and a decision about
        // what to do with output the user hasn't seen when they detach.
        if self.approval_view.frame.is_none()
            && let Some(client) = &mut self.client
            && let Some(fd) = client.write_fd()
            && let Err(err) = write_all_fd(fd, &buf[..n])
        {
            match client {
                AttachedClient::Terminal { .. } => {
                    warn!(
                        "PTY proxy: terminal output write failed for session {}: {}; detaching terminal client",
                        self.session_id, err
                    );
                    self.detach();
                }
                AttachedClient::Socket { output_open, .. } => {
                    // Someone can paste into an attached terminal and then close
                    // the window. We may still have several reads of their input
                    // waiting on this socket even though we can't send it output.
                    debug!(
                        "PTY proxy: attached socket stopped receiving output: {}",
                        err
                    );
                    *output_open = false;
                }
            }
        }

        MasterProxyOutcome::Data
    }

    /// Relay one immediately ready child-output chunk before a parent prompt.
    ///
    /// A zero-timeout readiness check keeps approval prompts responsive. Reading
    /// only one chunk prevents a continuously writing child from delaying them.
    fn relay_ready_master_output_once(&mut self) {
        let mut pfd = libc::pollfd {
            fd: self.master.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
            revents: 0,
        };

        // SAFETY: `pfd` points to one initialized pollfd that borrows the PTY
        // master fd for this synchronous, zero-timeout readiness check.
        let ret = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ret <= 0 {
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    debug!("PTY proxy: prompt relay poll failed: {}", err);
                }
            }
            return;
        }

        if pfd.revents & libc::POLLNVAL == 0
            && pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
        {
            let _ = self.proxy_master_to_client_once();
        }
    }

    /// Drain child output still queued on the PTY master after the child exits.
    ///
    /// `waitpid` can report the child exit before the supervisor has relayed the
    /// final terminal bytes. Draining here keeps parent-owned diagnostics and
    /// prompts ordered after the application's own stderr/stdout.
    pub fn drain_master_output(&mut self, quiet_timeout: Duration) {
        let mut quiet_deadline = Instant::now() + quiet_timeout;

        loop {
            let now = Instant::now();
            if now >= quiet_deadline {
                break;
            }
            let remaining = quiet_deadline.saturating_duration_since(now);
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut pfd = libc::pollfd {
                fd: self.master.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
                revents: 0,
            };

            let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if ret > 0 {
                if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    match self.proxy_master_to_client_once() {
                        MasterProxyOutcome::Data => {
                            quiet_deadline = Instant::now() + quiet_timeout;
                            continue;
                        }
                        MasterProxyOutcome::Retry => {
                            if pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                                break;
                            }
                            continue;
                        }
                        MasterProxyOutcome::Closed => break,
                    }
                }
                if pfd.revents & libc::POLLNVAL != 0 {
                    break;
                }
            } else if ret == 0 {
                break;
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    debug!("PTY proxy: post-exit drain poll failed: {}", err);
                    break;
                }
            }
        }
    }

    /// Proxy data from the attached client to the PTY master (user → child).
    ///
    /// Returns false if the PTY master became unavailable.
    #[must_use = "false indicates the PTY master is no longer usable"]
    pub fn proxy_client_to_master(&mut self) -> bool {
        // An approval wait can leave input pending after the outer loop has
        // already polled the client. Retry that input before reading another
        // batch, which would overwrite bytes we still owe the child.
        if !self.input.is_empty() {
            return self.write_input();
        }
        let client = match self.client.as_ref() {
            Some(c) => (c.read_fd(), c.is_terminal()),
            None => return true,
        };

        let mut buf = [0u8; 4096];
        let n = match read_fd_once(client.0, &mut buf) {
            Ok(ReadFdOutcome::Data(n)) => n,
            Ok(ReadFdOutcome::Eof) => {
                if client.1 {
                    info!(
                        "PTY proxy observed terminal stdin EOF for session {}; detaching terminal client",
                        self.session_id
                    );
                } else {
                    debug!("PTY proxy: attached socket client closed input");
                }
                self.detach();
                return true;
            }
            Ok(ReadFdOutcome::Retry) => return true,
            Err(err) => {
                if client.1 {
                    warn!(
                        "PTY proxy: terminal input read failed for session {}: {}; detaching terminal client",
                        self.session_id, err
                    );
                    self.detach();
                    return true;
                } else {
                    debug!("PTY proxy: attached socket client read failed: {}", err);
                    self.detach();
                    return true;
                }
            }
        };

        let in_approval_view = self.approval_view.frame.is_some();
        if in_approval_view && buf[..n] == [0x1b] {
            self.approval_view.dismiss();
            self.hide_approval_view();
            return true;
        }
        let mut forwarded = Zeroizing::new(self.filter_client_input(&buf[..n]));
        if in_approval_view {
            // A reply typed into the approval view must never answer the prompt
            // underneath it. Interrupt and quit still need to reach the child.
            forwarded.retain(|byte| matches!(*byte, 3 | 28));
        } else {
            // Record once, under the client that supplied these bytes. A retry
            // can run after an entirely different client has attached.
            self.capture_input(&forwarded);
        }
        if forwarded.is_empty() {
            return true;
        }
        self.input = forwarded;
        self.write_input()
    }

    /// Try one master write. Partial delivery yields to output and control events.
    pub(crate) fn write_input(&mut self) -> bool {
        let bytes = &self.input[self.written..];
        if bytes.is_empty() {
            return true;
        }
        // While a paste is waiting, the shell can start a new foreground job
        // or change which keys send signals. Use the settings for this write
        // and count a signal key only if the kernel actually accepts its byte.
        let chars = self.pty_signal_chars();
        let position = |key: Option<u8>| key.and_then(|key| bytes.iter().position(|&b| b == key));
        let intr = position(chars.as_ref().and_then(|c| c.interrupt));
        let quit = position(chars.as_ref().and_then(|c| c.quit));
        let group = if intr.is_some() || quit.is_some() {
            tcgetpgrp(&self.master).ok()
        } else {
            None
        };
        let n = match try_write(self.master.as_fd(), bytes) {
            Ok(n) => n,
            Err(err) => {
                warn!(
                    "PTY proxy: failed forwarding client input to PTY master for session {}: {}",
                    self.session_id, err
                );
                return false;
            }
        };
        if intr.is_some_and(|i| i < n) {
            self.interrupt_requested = self.interrupt_requested.or(group);
        }
        if quit.is_some_and(|i| i < n) {
            self.quit_requested = self.quit_requested.or(group);
        }
        // Typed input may be private. Wipe bytes as soon as the kernel takes
        // them, and release the buffer once there's nothing left to send.
        if n == bytes.len() {
            self.input = Zeroizing::default();
            self.written = 0;
        } else {
            self.input[self.written..self.written + n].zeroize();
            self.written += n;
        }
        true
    }

    /// If text and a detach shortcut arrive together, let the child receive
    /// the text first. Ctrl-Z waits for the same reason. Detaching the client
    /// separately cancels both pending actions.
    pub fn take_detach_request(&mut self) -> bool {
        self.input.is_empty() && std::mem::take(&mut self.detach_requested)
    }

    /// Once input drains, consume the old client's Ctrl-Z even if it has
    /// detached. A later terminal must never inherit that suspension.
    pub fn take_suspension_request(&mut self) -> bool {
        self.input.is_empty()
            && std::mem::take(&mut self.suspension_requested)
            && self
                .client
                .as_ref()
                .is_some_and(AttachedClient::is_terminal)
    }

    /// The process group to relay a seen interrupt to, once.
    pub fn take_interrupt_request(&mut self) -> Option<Pid> {
        std::mem::take(&mut self.interrupt_requested)
    }

    pub fn take_quit_request(&mut self) -> Option<Pid> {
        std::mem::take(&mut self.quit_requested)
    }

    /// Temporarily restore the local terminal so the parent can prompt.
    ///
    /// Child output must be relayed before the parent writes its prompt; otherwise
    /// the two terminal writers can appear in the wrong order. The parent output
    /// area is then normalized explicitly because restoring termios does not move
    /// the cursor or clear a partial line.
    ///
    /// Returns true when a terminal-backed client was paused and must later
    /// be resumed with [`Self::resume_terminal_after_prompt`].
    pub fn pause_terminal_for_prompt(&mut self) -> bool {
        self.hide_approval_view();
        if !self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
        {
            return false;
        }

        self.relay_ready_master_output_once();

        // A failed terminal write may detach the client while draining output.
        // Do not claim that the terminal was paused in that case.
        if !self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
        {
            return false;
        }

        let in_alt_screen = self.screen.alternate_screen_active();
        leave_attach_screen(in_alt_screen);
        self.restore_terminal();
        if !in_alt_screen {
            let (_row, col) = self.screen.cursor_position();
            if col > 0 {
                let _ = write_all_fd(libc::STDOUT_FILENO, b"\n");
            }
        }
        prepare_parent_output_area();
        true
    }

    /// Run a supervisor-owned prompt with the relay paused.
    ///
    /// While a terminal client is attached, the real terminal is in raw mode
    /// and its keystrokes are relayed to the child, so a prompt would render
    /// garbled and compete with the child for the user's answer. Restore
    /// cooked mode for the duration of `prompt`, then re-enter relay mode.
    /// Runs `prompt` unchanged when no terminal-backed client is attached.
    pub fn run_with_terminal_paused<T>(&mut self, prompt: impl FnOnce() -> T) -> T {
        let paused = self.pause_terminal_for_prompt();
        let result = prompt();
        if paused {
            self.resume_terminal_after_prompt();
        }
        result
    }

    /// Own the display while remote approval is pending, without stopping PTY
    /// reads or adding presentation bytes to the agent's captured output.
    pub(crate) fn service_approval_view(&mut self) {
        self.update_approval_view(&crate::approval_status::snapshot(), Instant::now());
    }

    fn update_approval_view(
        &mut self,
        pending: &std::collections::BTreeMap<uuid::Uuid, crate::approval_status::PendingApproval>,
        now: Instant,
    ) {
        if !self.show_approval_view || self.client.is_none() {
            return;
        }
        let Some(frame) = self.approval_view.render(pending, now) else {
            self.hide_approval_view();
            return;
        };
        if let Some(size) = current_winsize(self.master.as_raw_fd()) {
            let _ = self.apply_winsize(&size);
        }
        let size = self.screen.size();
        if self.approval_view.frame.as_ref() == Some(&frame) && self.approval_view.size == size {
            return;
        }
        if let Some(fd) = self.client.as_ref().and_then(AttachedClient::write_fd) {
            if self.approval_view.frame.is_none() {
                // Cancel any incomplete agent escape, then save keyboard reporting
                // and give this view ordinary Esc/Ctrl keys.
                let _ = write_all_fd(fd, b"\x18\x1b[>0u");
                if !self.screen.alternate_screen_active() {
                    let _ = write_all_fd(fd, ENTER_ALT_SCREEN.as_bytes());
                }
            }
            let _ = write_all_fd(fd, &approval_frame(&frame, size));
        }
        self.approval_view.frame = Some(frame);
        self.approval_view.size = size;
    }

    fn hide_approval_view(&mut self) {
        if self.approval_view.frame.take().is_none() {
            return;
        }
        if let Some(fd) = self.client.as_ref().and_then(AttachedClient::write_fd) {
            let _ = write_all_fd(fd, b"\x18\x1b[<u\x1b[0m\x1b[?25h");
            if !self.screen.alternate_screen_active() {
                let _ = write_all_fd(fd, EXIT_ALT_SCREEN.as_bytes());
            }
            let _ = write_all_fd(fd, b"\x1b[r\x1b[?6l\x1b[?7h\x1b[2J\x1b[H");
            let _ = write_all_fd(fd, &self.scrollback_snapshot());
            let _ = write_all_fd(
                fd,
                &self.screen.modes.restore(self.screen.cursor_position()),
            );
        }
    }

    /// Re-enter relay terminal mode after a supervisor-owned prompt.
    ///
    /// Returns true when a terminal-backed client was resumed.
    pub fn resume_terminal_after_prompt(&mut self) -> bool {
        if !self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
        {
            return false;
        }

        if self.saved_termios.is_none() {
            self.saved_termios = set_terminal_raw();
        }
        self.reenter_screen_for_resume();
        true
    }

    /// Restore terminal settings.
    pub(crate) fn restore_terminal(&mut self) {
        if let Some(ref termios) = self.saved_termios {
            let _ = nix::sys::termios::tcsetattr(
                std::io::stdin(),
                nix::sys::termios::SetArg::TCSANOW,
                termios,
            );
            self.saved_termios = None;
        }
    }

    pub fn sync_current_terminal_winsize(&mut self) {
        if self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
            && let Some(winsize) = get_terminal_winsize()
        {
            let _ = self.apply_winsize(&winsize);
        }
    }

    pub fn apply_resize_update(&mut self) {
        if self.resize_notifier.is_none() {
            return;
        }

        let mut buf = [0u8; RESIZE_MESSAGE_LEN];
        loop {
            let recv_result = match self.resize_notifier.as_ref() {
                Some(notifier) => notifier.recv(&mut buf),
                None => return,
            };
            match recv_result {
                Ok(RESIZE_MESSAGE_LEN) => {
                    if let Some(winsize) = decode_resize_message(&buf) {
                        let _ = self.apply_winsize(&winsize);
                    }
                }
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.resize_notifier = None;
                    break;
                }
            }
        }
    }

    fn apply_winsize(&mut self, winsize: &Winsize) -> bool {
        if winsize.ws_row == 0 || winsize.ws_col == 0 {
            return false;
        }

        let target_rows = winsize.ws_row.max(1);
        let target_cols = winsize.ws_col.max(1);
        let (current_rows, current_cols) = self.screen.size();
        if current_rows == target_rows && current_cols == target_cols {
            return false;
        }

        unsafe {
            let _ = libc::ioctl(
                self.master.as_raw_fd(),
                libc::TIOCSWINSZ,
                winsize as *const Winsize,
            );
        }
        self.screen
            .resize(target_rows as usize, target_cols as usize);
        if let Some(capture) = self.capture.as_mut() {
            capture.resize(target_cols, target_rows);
        }
        true
    }

    /// Install session terminal capture. Records the initial client.
    pub(crate) fn set_capture(&mut self, mut capture: crate::terminal_capture::TerminalCapture) {
        if self.client.is_some() {
            capture.lifecycle(crate::terminal_capture::events::Lifecycle::ClientAttached {
                client: self.client_label.clone(),
            });
        }
        self.capture = Some(capture);
        self.sample_foreground();
    }

    /// Record a supervisor lifecycle event, when capture is on.
    pub(crate) fn capture_lifecycle(&mut self, event: crate::terminal_capture::events::Lifecycle) {
        if let Some(capture) = self.capture.as_mut() {
            capture.lifecycle(event);
        }
    }

    /// Periodic capture housekeeping from the supervisor loop.
    ///
    /// Returns the reason the first time a required recording destination
    /// fails, so the caller can stop the session.
    pub(crate) fn service_capture(&mut self) -> Option<String> {
        let capture = self.capture.as_mut()?;
        if capture.wants_foreground_sample() {
            self.sample_foreground();
        }
        let reason = self.capture.as_mut()?.tick()?;
        if self.capture_stop_requested {
            return None;
        }
        self.capture_stop_requested = true;
        Some(reason)
    }

    /// Finish capture: record the exit and close the last chunk.
    pub(crate) fn finish_capture(
        &mut self,
        status: String,
    ) -> Option<crate::terminal_capture::CaptureSummary> {
        self.capture.take().map(|capture| capture.finish(status))
    }

    fn capture_input(&mut self, bytes: &[u8]) {
        if self.capture.is_none() || bytes.is_empty() {
            return;
        }
        // Read the slave's mode before recording the batch, so password-mode
        // input (ICANON on, ECHO off) is never captured (NEP-0010 §3.2).
        // If the mode cannot be read, assume password mode: fail closed.
        let mode = nix::sys::termios::tcgetattr(&self.master).ok().map(|t| {
            (
                t.local_flags
                    .contains(nix::sys::termios::LocalFlags::ICANON),
                t.local_flags.contains(nix::sys::termios::LocalFlags::ECHO),
            )
        });
        let label = self.client_label.clone();
        if let Some(capture) = self.capture.as_mut() {
            let (icanon, echo) = mode.unwrap_or((true, false));
            capture.observe_mode(icanon, echo);
            capture.input(&label, bytes);
        }
        self.sample_foreground();
    }

    fn sample_foreground(&mut self) {
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        let Ok(pgid) = nix::unistd::tcgetpgrp(&self.master) else {
            return;
        };
        let raw = pgid.as_raw();
        capture.foreground(raw, foreground_executable(raw));
    }

    fn persist_attachment_state(&self, attachment: crate::session::SessionAttachment) {
        if let Err(e) = crate::session::update_session_attachment(&self.session_id, attachment) {
            warn!(
                "Failed to update session {} attachment state: {}",
                self.session_id, e
            );
        }
    }

    fn record_output(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }

        let first_output = self.scrollback.is_empty();
        if let Some(size) = current_winsize(self.master.as_raw_fd()) {
            let _ = self.apply_winsize(&size);
        }
        if self.capture.is_some() {
            // Local SIGWINCH resizes the master directly from a signal
            // handler; pick the new size up here so it precedes the output
            // drawn at that size.
            let size = current_winsize(self.master.as_raw_fd());
            if let Some(capture) = self.capture.as_mut() {
                if let Some(size) = size {
                    capture.resize(size.ws_col, size.ws_row);
                }
                capture.output(crate::terminal_capture::events::OutputStream::Pty, bytes);
            }
        }
        self.screen.apply_bytes(bytes);
        let notifications = self.screen.take_notifications();
        if let Some(capture) = self.capture.as_mut() {
            for kind in notifications {
                capture.notification(kind);
            }
        }

        if bytes.len() >= SCROLLBACK_LIMIT_BYTES {
            self.scrollback.clear();
            self.scrollback.extend(
                bytes[bytes.len() - SCROLLBACK_LIMIT_BYTES..]
                    .iter()
                    .copied(),
            );
            if first_output {
                info!(
                    "PTY proxy observed first PTY output for session {} ({} bytes, screen snapshot saturated)",
                    self.session_id,
                    bytes.len()
                );
            }
            return;
        }

        let overflow = self
            .scrollback
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(SCROLLBACK_LIMIT_BYTES);
        if overflow > 0 {
            drop(self.scrollback.drain(..overflow));
        }
        self.scrollback.extend(bytes.iter().copied());
        if first_output {
            info!(
                "PTY proxy observed first PTY output for session {} ({} bytes)",
                self.session_id,
                bytes.len()
            );
        }
    }

    fn scrollback_snapshot(&self) -> Vec<u8> {
        self.screen.render()
    }

    /// Return captured terminal output as plain text for diagnostic analysis.
    ///
    /// Called after the child exits so the supervisor can search for
    /// sandbox-related error messages in the terminal output.
    pub fn screen_plaintext(&self) -> String {
        let mut captured = Vec::with_capacity(self.scrollback.len());
        captured.extend(self.scrollback.iter().copied());
        let scrollback = String::from_utf8_lossy(&captured).into_owned();
        let screen = self.screen.render_plaintext();

        if scrollback.trim().is_empty() {
            return screen;
        }

        if screen.trim().is_empty() || scrollback.contains(screen.trim_end()) {
            return scrollback;
        }

        format!("{scrollback}\n{screen}")
    }

    /// Returns true once the child has rendered visible terminal content.
    pub fn has_visible_output(&self) -> bool {
        self.screen
            .render_plaintext()
            .chars()
            .any(|ch| !ch.is_whitespace())
    }

    /// Returns true once the child appears interactive: either it has entered
    /// alt-screen (TUI) or it has written visible non-whitespace output (REPL,
    /// shell, readline prompt). Both signals mean the process is running and
    /// the startup-timeout should not fire.
    pub fn is_interactive(&self) -> bool {
        self.screen.alternate_screen_active() || self.has_visible_output()
    }

    fn attach_replay_bytes(&self) -> Vec<u8> {
        let plaintext = self.screen.render_plaintext();
        let raw_scrollback_present = !self.scrollback.is_empty();
        select_attach_replay_bytes(
            self.screen.alternate_screen_active(),
            raw_scrollback_present,
            self.scrollback.iter().copied().collect(),
            self.scrollback_snapshot(),
            &plaintext,
        )
    }

    fn write_debug_capture(&self) {
        let Some(dir) = std::env::var_os("NONO_PTY_DEBUG_DIR").map(PathBuf::from) else {
            return;
        };

        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }

        let prefix = format!(
            "{}-{}",
            self.session_id,
            chrono::Utc::now().timestamp_millis()
        );
        let scrollback_path = dir.join(format!("{prefix}-scrollback.bin"));
        let snapshot_path = dir.join(format!("{prefix}-snapshot.bin"));
        let plaintext_path = dir.join(format!("{prefix}-screen.txt"));
        let metadata_path = dir.join(format!("{prefix}-meta.txt"));

        let scrollback: Vec<u8> = self.scrollback.iter().copied().collect();
        let snapshot = self.scrollback_snapshot();
        let plaintext = self.screen.render_plaintext();
        let (rows, cols) = self.screen.size();
        let (cursor_row, cursor_col) = self.screen.cursor_position();
        let metadata = format!(
            "session_id={}\nrows={}\ncols={}\ncursor_row={}\ncursor_col={}\nalternate_screen_active={}\nscrollback_len={}\n",
            self.session_id,
            rows,
            cols,
            cursor_row,
            cursor_col,
            self.screen.alternate_screen_active(),
            self.scrollback.len()
        );

        let _ = std::fs::write(scrollback_path, scrollback);
        let _ = std::fs::write(snapshot_path, snapshot);
        let _ = std::fs::write(plaintext_path, plaintext);
        let _ = std::fs::write(metadata_path, metadata);
    }
    fn filter_client_input(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut forwarded = Vec::with_capacity(bytes.len());
        let is_terminal = self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal);
        for (i, &byte) in bytes.iter().enumerate() {
            if is_terminal && byte == 0x1A {
                self.suspension_requested = true;
                continue;
            }
            if self.maybe_consume_enhanced_detach_byte(byte, &mut forwarded) {
                continue;
            }

            if self.detach_sequence.is_empty() {
                forwarded.push(byte);
                continue;
            }

            if byte == self.detach_sequence[self.pending_detach_match_len] {
                self.pending_detach_match_len += 1;
                if self.pending_detach_match_len == self.detach_sequence.len() {
                    self.detach_requested = true;
                    info!(
                        "PTY proxy in-band detach sequence matched for session {}",
                        self.session_id
                    );
                    self.pending_detach_match_len = 0;
                }
                continue;
            }

            // Only buffer \x1b for enhanced CSI-u detach matching when '['
            // immediately follows in the same read batch. A bare ESC with no
            // '[' following is a standalone Escape key and must be forwarded immediately.
            if self.should_start_enhanced_detach_match(byte)
                && bytes.get(i + 1).copied() == Some(b'[')
            {
                self.pending_detach_escape.push(byte);
                continue;
            }

            if self.pending_detach_match_len > 0 {
                forwarded.extend_from_slice(&self.detach_sequence[..self.pending_detach_match_len]);
                self.pending_detach_match_len = 0;
                if byte == self.detach_sequence[0] {
                    self.pending_detach_match_len = 1;
                    continue;
                }
            }

            forwarded.push(byte);
        }
        forwarded
    }

    /// The interrupt and quit bytes the pty will act on.
    fn pty_signal_chars(&self) -> Option<PtySignalChars> {
        PtySignalChars::from_termios(&tcgetattr(&self.master).ok()?)
    }

    fn should_start_enhanced_detach_match(&self, byte: u8) -> bool {
        if byte != b'\x1b' {
            return false;
        }
        // Terminal clients may send Ctrl-Z as a kitty-protocol CSI-u sequence
        // (\x1b[122;5u or \x1b[90;5u) instead of raw 0x1A. Buffer any ESC from
        // a terminal so maybe_consume_enhanced_detach_byte can check it for
        // suspension. Socket clients only buffer when the detach key itself
        // supports enhanced (CSI-u) matching.
        if self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
        {
            return true;
        }
        self.detach_sequence
            .get(self.pending_detach_match_len)
            .copied()
            .is_some_and(detach_key_supports_enhanced_match)
    }

    fn maybe_consume_enhanced_detach_byte(&mut self, byte: u8, forwarded: &mut Vec<u8>) -> bool {
        if self.pending_detach_escape.is_empty() {
            return false;
        }

        self.pending_detach_escape.push(byte);

        // Check for a kitty-protocol Ctrl-Z (\x1b[122;5u or \x1b[90;5u) before
        // the detach key. control_key_candidates(0x1a) is [90, 122], so the
        // existing matcher recognizes both encodings. Only a completed match is
        // intercepted (swallowed + suspension requested); Pending and Invalid
        // fall through to the detach logic below, which keeps the buffer-length
        // guard and still recognizes a detach CSI-u sequence.
        if self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
            && matches!(
                match_enhanced_key_sequence(&self.pending_detach_escape, 0x1a),
                EnhancedKeyMatch::Matched
            )
        {
            self.suspension_requested = true;
            self.pending_detach_escape.clear();
            return true;
        }

        let Some(expected_key) = self
            .detach_sequence
            .get(self.pending_detach_match_len)
            .copied()
        else {
            self.flush_pending_detach_escape(forwarded);
            return true;
        };

        match match_enhanced_key_sequence(&self.pending_detach_escape, expected_key) {
            EnhancedKeyMatch::Pending => {
                if self.pending_detach_escape.len() > MAX_ENHANCED_KEY_SEQUENCE_LEN {
                    self.flush_pending_detach_escape(forwarded);
                }
            }
            EnhancedKeyMatch::Matched => {
                self.pending_detach_escape.clear();
                self.pending_detach_match_len += 1;
                if self.pending_detach_match_len == self.detach_sequence.len() {
                    self.pending_detach_match_len = 0;
                    self.detach_requested = true;
                    info!(
                        "PTY proxy in-band detach sequence matched for session {}",
                        self.session_id
                    );
                }
            }
            EnhancedKeyMatch::Invalid => {
                if self.detach_sequence[..self.pending_detach_match_len]
                    .iter()
                    .any(|&key| is_enhanced_key_echo(&self.pending_detach_escape, key))
                {
                    self.pending_detach_escape.clear();
                } else {
                    self.flush_pending_detach_escape(forwarded);
                }
            }
        }

        true
    }

    fn flush_pending_detach_escape(&mut self, forwarded: &mut Vec<u8>) {
        if self.pending_detach_match_len > 0 {
            forwarded.extend_from_slice(&self.detach_sequence[..self.pending_detach_match_len]);
            self.pending_detach_match_len = 0;
        }
        forwarded.extend_from_slice(&self.pending_detach_escape);
        self.pending_detach_escape.clear();
    }
}

pub(crate) enum EnhancedKeyMatch {
    Pending,
    Matched,
    Invalid,
}

pub(crate) fn detach_key_supports_enhanced_match(key: u8) -> bool {
    key.is_ascii_graphic() || key == b' ' || control_key_candidates(key).is_some()
}

pub(crate) fn match_enhanced_key_sequence(bytes: &[u8], expected_key: u8) -> EnhancedKeyMatch {
    if bytes.is_empty() {
        return EnhancedKeyMatch::Pending;
    }
    if bytes[0] != b'\x1b' {
        return EnhancedKeyMatch::Invalid;
    }
    if bytes.len() == 1 {
        return EnhancedKeyMatch::Pending;
    }
    if bytes[1] != b'[' {
        return EnhancedKeyMatch::Invalid;
    }
    if bytes.len() == 2 {
        return EnhancedKeyMatch::Pending;
    }

    let payload = &bytes[2..];
    let Some((&last, body)) = payload.split_last() else {
        return EnhancedKeyMatch::Pending;
    };

    if last == b'u' {
        let Some(report) = parse_csi_u_key_report(body) else {
            return EnhancedKeyMatch::Invalid;
        };
        // Only a press advances a detach match. Repeat and release reports
        // (kitty "report event types") are handled by is_enhanced_key_echo.
        return if report.event_type == KITTY_EVENT_PRESS
            && enhanced_key_matches(expected_key, report.codepoint, report.modifiers)
        {
            EnhancedKeyMatch::Matched
        } else {
            EnhancedKeyMatch::Invalid
        };
    }

    if last == b'~' {
        let fields: Vec<&[u8]> = body.split(|b| *b == b';').collect();
        if fields.len() == 3
            && fields[0] == b"27"
            && fields[1].iter().all(|b| b.is_ascii_digit())
            && fields[2].iter().all(|b| b.is_ascii_digit())
        {
            let Some(modifiers) = parse_ascii_u32(fields[1]) else {
                return EnhancedKeyMatch::Invalid;
            };
            let Some(codepoint) = parse_ascii_u32(fields[2]) else {
                return EnhancedKeyMatch::Invalid;
            };
            return if enhanced_key_matches(expected_key, codepoint, modifiers) {
                EnhancedKeyMatch::Matched
            } else {
                EnhancedKeyMatch::Invalid
            };
        }
    }

    if (last.is_ascii_digit() || matches!(last, b';' | b':'))
        && body
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b';' | b':' | b'~'))
    {
        return EnhancedKeyMatch::Pending;
    }

    EnhancedKeyMatch::Invalid
}

/// Returns true when `bytes` is a complete kitty CSI-u repeat or release
/// report for `key`.
///
/// Applications that enable kitty event reporting (e.g. pi pushes flags 7)
/// make the terminal send `\x1b[93;5:3u` after the `\x1b[93;5u` press of
/// Ctrl-]. Detach matchers use this to swallow those reports for keys already
/// matched instead of letting them reset a partial detach sequence.
pub(crate) fn is_enhanced_key_echo(bytes: &[u8], key: u8) -> bool {
    let Some(body) = bytes
        .strip_prefix(b"\x1b[")
        .and_then(|rest| rest.strip_suffix(b"u"))
    else {
        return false;
    };
    parse_csi_u_key_report(body).is_some_and(|report| {
        report.event_type != KITTY_EVENT_PRESS
            && enhanced_key_matches(key, report.codepoint, report.modifiers)
    })
}

const KITTY_EVENT_PRESS: u32 = 1;
/// Caps Lock and Num Lock bits of a kitty modifier mask; they do not change
/// which key was pressed.
const KITTY_LOCK_MODIFIER_BITS: u32 = 64 | 128;

struct CsiUKeyReport {
    codepoint: u32,
    modifiers: u32,
    event_type: u32,
}

/// Parse the body of `CSI key[:shifted[:base]] [; modifiers[:event] [; text]] u`.
fn parse_csi_u_key_report(body: &[u8]) -> Option<CsiUKeyReport> {
    if body.is_empty()
        || !body
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b';' | b':'))
    {
        return None;
    }
    let mut fields = body.split(|b| *b == b';');
    let codepoint = parse_ascii_u32(fields.next()?.split(|b| *b == b':').next()?)?;

    let (modifiers, event_type) = match fields.next() {
        None => (1, KITTY_EVENT_PRESS),
        Some(field) => {
            let mut parts = field.split(|b| *b == b':');
            let modifiers = match parts.next() {
                Some(m) if !m.is_empty() => parse_ascii_u32(m)?,
                _ => 1,
            };
            let event_type = match parts.next() {
                Some(e) if !e.is_empty() => parse_ascii_u32(e)?,
                _ => KITTY_EVENT_PRESS,
            };
            (modifiers, event_type)
        }
    };
    let modifiers = modifiers
        .checked_sub(1)
        .map(|bits| (bits & !KITTY_LOCK_MODIFIER_BITS).saturating_add(1))?;

    Some(CsiUKeyReport {
        codepoint,
        modifiers,
        event_type,
    })
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    std::str::from_utf8(bytes).ok()?.parse::<u32>().ok()
}

fn enhanced_key_matches(expected_key: u8, codepoint: u32, modifiers: u32) -> bool {
    if modifiers == 1 {
        return codepoint == u32::from(expected_key)
            && expected_key.is_ascii_graphic().then_some(()).is_some()
            || (expected_key == b' ' && codepoint == u32::from(expected_key));
    }

    if modifiers == 5 {
        return control_key_candidates(expected_key).is_some_and(|candidates| {
            candidates
                .into_iter()
                .any(|candidate| codepoint == candidate)
        });
    }

    false
}

fn control_key_candidates(expected_key: u8) -> Option<[u32; 2]> {
    match expected_key {
        0x01..=0x1a => Some([
            u32::from(expected_key + 0x40),
            u32::from(expected_key + 0x60),
        ]),
        0x1b..=0x1f => Some([
            u32::from(expected_key + 0x40),
            u32::from(expected_key + 0x40),
        ]),
        _ => None,
    }
}

/// Restore the screen and input modes after a remote terminal attachment.
///
/// A hosted application may enable kitty CSI-u keyboard reporting, mouse
/// tracking, or bracketed paste. Termios restoration alone does not disable
/// those terminal-emulator modes, so a returning shell would otherwise receive
/// encoded input such as `\x1b[99;5u` for Ctrl-C.
pub(crate) fn restore_terminal_modes_after_attach(in_alt_screen: bool, rows: u16) {
    let _ = write_all_fd(
        libc::STDOUT_FILENO,
        &remote_terminal_restore_escape(in_alt_screen, rows),
    );
    drain_terminal_output(libc::STDOUT_FILENO);
}

fn remote_terminal_restore_escape(in_alt_screen: bool, rows: u16) -> Vec<u8> {
    // End synchronized rendering and reset drawing attributes/margins before
    // restoring the shell. A normal-screen TUI may leave a coloured background
    // or a restricted scroll region behind.
    let mut bytes = b"\x1b[?2026l\x1b[0m\x1b[r\x1b[?6l".to_vec();
    bytes.extend_from_slice(TERMINAL_RESTORE_NORMAL);
    if in_alt_screen {
        // Return to the shell buffer before cleaning the viewport. Replay and
        // remote cursor-save sequences can leave its restored cursor above the
        // connection banner, so that cursor is not a safe place for a notice.
        bytes.extend_from_slice(EXIT_ALT_SCREEN.as_bytes());
    }
    // Reset again after switching buffers: restoring the saved cursor can
    // restore attributes too. Move the old viewport into native scrollback,
    // explicitly erase the visible display, and place the shell at its top.
    // ED 2 leaves scrollback intact; never send ED 3 here.
    bytes.extend_from_slice(b"\x1b[0m\x1b[r\x1b[?6l");
    bytes.extend_from_slice(format!("\x1b[{}S\x1b[2J\x1b[H", rows.max(1)).as_bytes());
    bytes
}

fn compose_replay_body(
    alternate_screen_active: bool,
    raw_scrollback: Vec<u8>,
    rendered_snapshot: Vec<u8>,
    rendered_plaintext: &str,
) -> Vec<u8> {
    if raw_scrollback.is_empty() {
        return rendered_snapshot;
    }

    if !alternate_screen_active {
        // Normal-screen: the raw history already drove the child's vt100
        // parser to its current state, so replaying it verbatim restores the
        // outer terminal to that same state. We deliberately do NOT append
        // `rendered_snapshot` here — vt100's `state_formatted` repaints the
        // viewport with row text followed by `\r\n`, and each newline at the
        // bottom scrolls the outer terminal, pushing the last screenful of
        // content into the native scrollback a second time. The symptom is a
        // visibly duplicated tail when the user scrolls up after reattach.
        return raw_scrollback;
    }

    // Alt-screen: append the snapshot after the raw history so the alt buffer
    // is painted to its current state even if the raw scrollback was
    // truncated past the alt-screen entry. Duplication here is invisible
    // because the alt-screen buffer doesn't feed the outer terminal's native
    // scrollback.
    if rendered_snapshot.is_empty() || rendered_plaintext.trim().is_empty() {
        raw_scrollback
    } else {
        let mut replay = raw_scrollback;
        replay.extend_from_slice(&rendered_snapshot);
        replay
    }
}

/// CSI 3 J — erase saved lines (xterm). Wipes the outer terminal's native
/// scrollback buffer without touching the currently visible area.
const ERASE_NATIVE_SCROLLBACK: &[u8] = b"\x1b[3J";

fn select_attach_replay_bytes(
    alternate_screen_active: bool,
    raw_scrollback_present: bool,
    raw_scrollback: Vec<u8>,
    rendered_snapshot: Vec<u8>,
    rendered_plaintext: &str,
) -> Vec<u8> {
    let raw_replay_restores_alternate_screen = if alternate_screen_active {
        let mut tracker = AltScreenTracker::default();
        tracker.observe(&raw_scrollback);
        tracker.in_alt_screen
    } else {
        false
    };
    let body = compose_replay_body(
        alternate_screen_active,
        raw_scrollback,
        rendered_snapshot,
        rendered_plaintext,
    );
    if alternate_screen_active {
        if raw_replay_restores_alternate_screen {
            body
        } else {
            // Force the outer terminal into the alternate screen only when the
            // retained raw history was truncated past the child's active
            // alternate-screen entry. When the history still contains that entry,
            // replay it from the normal screen so the terminal saves the rebuilt
            // child shell buffer. Otherwise leaving the TUI later would restore
            // the host's pre-attach buffer instead of the child's normal screen.
            let mut out =
                Vec::with_capacity(ATTACH_SCREEN_ENTER_ESCAPE.len().saturating_add(body.len()));
            out.extend_from_slice(ATTACH_SCREEN_ENTER_ESCAPE);
            out.extend_from_slice(&body);
            out
        }
    } else if raw_scrollback_present {
        // Normal-screen, session has produced output: wipe the outer
        // terminal's native scrollback before replaying so the user doesn't
        // end up with two copies of the session history stacked on top of
        // each other (the first left behind by a prior live attach, the
        // second delivered by this replay). We only do this when there is
        // actually history to replay; a first-attach-before-any-output would
        // otherwise lose the user's pre-session shell scrollback for no
        // reason.
        let mut out = Vec::with_capacity(ERASE_NATIVE_SCROLLBACK.len().saturating_add(body.len()));
        out.extend_from_slice(ERASE_NATIVE_SCROLLBACK);
        out.extend_from_slice(&body);
        out
    } else {
        body
    }
}

/// Window size of a freshly opened PTY, as `(cols, rows)`.
pub(crate) fn pty_pair_size(pair: &PtyPair) -> Option<(u16, u16)> {
    current_winsize(pair.master.as_raw_fd())
        .filter(|w| w.ws_col > 0 && w.ws_row > 0)
        .map(|w| (w.ws_col, w.ws_row))
}

fn current_winsize(fd: RawFd) -> Option<Winsize> {
    let mut ws: Winsize = unsafe { std::mem::zeroed() };
    let ret = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    if ret == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        Some(ws)
    } else {
        None
    }
}

fn remove_stale_attach_socket(attach_path: &Path) -> Result<()> {
    let metadata = match std::fs::symlink_metadata(attach_path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(NonoError::ConfigWrite {
                path: attach_path.to_path_buf(),
                source: e,
            });
        }
    };

    if !metadata.file_type().is_socket() {
        return Err(NonoError::ConfigParse(format!(
            "Refusing to replace non-socket attach path {}",
            attach_path.display()
        )));
    }

    std::fs::remove_file(attach_path).map_err(|e| NonoError::ConfigWrite {
        path: attach_path.to_path_buf(),
        source: e,
    })
}

fn bind_attach_listener(bind_path: &Path, canonical_path: &Path) -> Result<UnixListener> {
    struct UmaskGuard(libc::mode_t);

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    let _umask_guard = UmaskGuard(unsafe { libc::umask(0o177) });
    // Bind through the short symlinked `bind_path` (keeps `sun_path` in-bounds),
    let listener = UnixListener::bind(bind_path).map_err(|e| NonoError::ConfigWrite {
        path: canonical_path.to_path_buf(),
        source: e,
    })?;

    #[cfg(unix)]
    {
        let perms = std::fs::Permissions::from_mode(0o600);
        std::fs::set_permissions(canonical_path, perms).map_err(|e| NonoError::ConfigWrite {
            path: canonical_path.to_path_buf(),
            source: e,
        })?;
    }

    Ok(listener)
}

fn authenticate_attach_peer(sock_fd: RawFd) -> Result<()> {
    let current_uid = unsafe { libc::geteuid() } as u32;
    let peer = nono::supervisor::socket::peer_credentials(sock_fd)?;
    if peer.uid != current_uid {
        Err(NonoError::ConfigParse(format!(
            "attach peer uid {} does not match current uid {}",
            peer.uid, current_uid
        )))
    } else if !nono::supervisor::socket::peer_in_same_user_namespace(peer.pid)? {
        Err(NonoError::ConfigParse(format!(
            "attach peer pid {} is not in the current user namespace",
            peer.pid
        )))
    } else {
        Ok(())
    }
}

impl Drop for PtyProxy {
    fn drop(&mut self) {
        self.hide_approval_view();
        if self
            .client
            .as_ref()
            .is_some_and(AttachedClient::is_terminal)
        {
            write_detach_terminal_reset(libc::STDOUT_FILENO, self.screen.alternate_screen_active());
        }
        self.restore_terminal();
        let _ = std::fs::remove_file(&self.attach_path);
    }
}

/// Put the terminal into raw mode, returning the saved settings.
fn set_terminal_raw() -> Option<nix::sys::termios::Termios> {
    use nix::sys::termios;

    let stdin_fd = std::io::stdin();

    let original = match termios::tcgetattr(&stdin_fd) {
        Ok(t) => t,
        Err(_) => return None, // Not a terminal
    };

    let mut raw = original.clone();
    termios::cfmakeraw(&mut raw);

    if let Err(e) = termios::tcsetattr(&stdin_fd, termios::SetArg::TCSANOW, &raw) {
        warn!("Failed to set raw terminal mode: {}", e);
        return None;
    }

    Some(original)
}

fn get_fd_flags(fd: RawFd) -> Option<libc::c_int> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return None;
    }
    Some(flags)
}

fn set_fd_flags(fd: RawFd, flags: libc::c_int) -> bool {
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags) == 0 }
}

fn set_nonblocking(fd: RawFd) -> bool {
    let Some(flags) = get_fd_flags(fd) else {
        return false;
    };
    set_fd_flags(fd, flags | libc::O_NONBLOCK)
}

/// Client-side state machine that snoops outgoing bytes for alternate-screen
/// enter (`\x1b[?1049h`) and exit (`\x1b[?1049l`) sequences so we can decide
/// whether to emit a screen-clearing restore escape when the attach exits.
///
/// Keeping this on the client (rather than asking the supervisor over the
/// protocol) keeps the change self-contained and also copes with the case
/// where the socket closes unexpectedly.
#[derive(Default)]
pub(crate) struct AltScreenTracker {
    pub(crate) in_alt_screen: bool,
    /// Trailing bytes retained from the previous chunk so a 7-byte escape
    /// split across two reads is still matched.
    tail: Vec<u8>,
}

const ALT_SCREEN_ENTER_SEQ: &[u8] = ENTER_ALT_SCREEN.as_bytes();
const ALT_SCREEN_EXIT_SEQ: &[u8] = EXIT_ALT_SCREEN.as_bytes();

impl AltScreenTracker {
    pub(crate) fn observe(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut combined = std::mem::take(&mut self.tail);
        combined.extend_from_slice(bytes);

        let seq_len = ALT_SCREEN_ENTER_SEQ.len();
        let mut i = 0;
        while i + seq_len <= combined.len() {
            let window = &combined[i..i + seq_len];
            if window == ALT_SCREEN_ENTER_SEQ {
                self.in_alt_screen = true;
                i += seq_len;
            } else if window == ALT_SCREEN_EXIT_SEQ {
                self.in_alt_screen = false;
                i += seq_len;
            } else {
                i += 1;
            }
        }
        // Preserve the tail (up to seq_len - 1 bytes) so a split match at the
        // chunk boundary is detected on the next call.
        self.tail = combined[i..].to_vec();
    }
}

fn write_stdout_tracked(tracker: &mut AltScreenTracker, bytes: &[u8]) -> std::io::Result<()> {
    write_all_fd(libc::STDOUT_FILENO, bytes)?;
    tracker.observe(bytes);
    Ok(())
}

fn drain_socket_replay(sock_fd: RawFd, tracker: &mut AltScreenTracker) {
    let original_flags = match get_fd_flags(sock_fd) {
        Some(flags) => flags,
        None => return,
    };

    let needs_restore = original_flags & libc::O_NONBLOCK == 0;
    if needs_restore && !set_fd_flags(sock_fd, original_flags | libc::O_NONBLOCK) {
        return;
    }

    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(sock_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };

        if n > 0 {
            if write_stdout_tracked(tracker, &buf[..n as usize]).is_err() {
                break;
            }
            continue;
        }

        if n == 0 {
            break;
        }

        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => break,
            _ => break,
        }
    }

    if needs_restore {
        let _ = set_fd_flags(sock_fd, original_flags);
    }
}

fn encode_attach_handshake(winsize: Option<Winsize>) -> [u8; ATTACH_HANDSHAKE_LEN] {
    let ws = match winsize {
        Some(ws) => ws,
        None => Winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    };

    let mut buf = [0u8; ATTACH_HANDSHAKE_LEN];
    buf[..4].copy_from_slice(&ATTACH_HANDSHAKE_MAGIC);
    buf[4..6].copy_from_slice(&ws.ws_row.to_be_bytes());
    buf[6..8].copy_from_slice(&ws.ws_col.to_be_bytes());
    buf
}

fn encode_attach_request_frame(winsize: Option<Winsize>) -> [u8; ATTACH_HANDSHAKE_LEN + 1] {
    let handshake = encode_attach_handshake(winsize);
    let mut buf = [0u8; ATTACH_HANDSHAKE_LEN + 1];
    buf[0] = ATTACH_REQUEST_ATTACH;
    buf[1..].copy_from_slice(&handshake);
    buf
}

fn decode_attach_handshake(buf: &[u8; ATTACH_HANDSHAKE_LEN]) -> Option<Winsize> {
    if buf[..4] != ATTACH_HANDSHAKE_MAGIC {
        return None;
    }

    Some(Winsize {
        ws_row: u16::from_be_bytes([buf[4], buf[5]]),
        ws_col: u16::from_be_bytes([buf[6], buf[7]]),
        ws_xpixel: 0,
        ws_ypixel: 0,
    })
}

fn encode_resize_message(winsize: Winsize) -> [u8; RESIZE_MESSAGE_LEN] {
    let mut buf = [0u8; RESIZE_MESSAGE_LEN];
    buf[..2].copy_from_slice(&winsize.ws_row.to_be_bytes());
    buf[2..4].copy_from_slice(&winsize.ws_col.to_be_bytes());
    buf
}

fn decode_resize_message(buf: &[u8; RESIZE_MESSAGE_LEN]) -> Option<Winsize> {
    let ws_row = u16::from_be_bytes([buf[0], buf[1]]);
    let ws_col = u16::from_be_bytes([buf[2], buf[3]]);
    if ws_row == 0 || ws_col == 0 {
        return None;
    }
    Some(Winsize {
        ws_row,
        ws_col,
        ws_xpixel: 0,
        ws_ypixel: 0,
    })
}

fn send_attach_handshake(stream: &mut UnixStream) -> Result<()> {
    let handshake = encode_attach_request_frame(get_terminal_winsize());
    stream.write_all(&handshake).map_err(|e| {
        if is_socket_disconnect(&e) {
            return NonoError::SessionGone;
        }
        NonoError::ConfigParse(format!("Failed to send attach handshake: {}", e))
    })
}

fn send_attach_resize(socket: &UnixDatagram, winsize: Winsize) -> Result<()> {
    let msg = encode_resize_message(winsize);
    socket.send(&msg).map_err(|e| {
        NonoError::SandboxInit(format!("Failed to send attach resize update: {}", e))
    })?;
    Ok(())
}

fn recv_fd_over_stream(stream: &UnixStream) -> Result<OwnedFd> {
    nono::supervisor::socket::recv_fd_via_socket(stream.as_raw_fd())
}

fn send_fd_over_stream(stream: &UnixStream, fd: RawFd) -> Result<()> {
    nono::supervisor::socket::send_fd_via_socket(stream.as_raw_fd(), fd)
}

fn recv_attach_resize_socket(stream: &UnixStream) -> Result<Option<UnixDatagram>> {
    let fd = recv_fd_over_stream(stream)?;
    let raw_fd = fd.into_raw_fd();
    let socket = unsafe { UnixDatagram::from_raw_fd(raw_fd) };
    if !set_nonblocking(socket.as_raw_fd()) {
        return Err(NonoError::SandboxInit(
            "Failed to set attach resize socket nonblocking".to_string(),
        ));
    }
    Ok(Some(socket))
}

fn leave_attach_screen(in_alt_screen: bool) {
    let esc = if in_alt_screen {
        terminal_restore_escape(false)
    } else {
        TERMINAL_RESTORE_NORMAL
    };
    let _ = write_all_fd(libc::STDOUT_FILENO, esc);
    drain_terminal_output(libc::STDOUT_FILENO);
}

fn prepare_parent_output_area() {
    let _ = write_all_fd(libc::STDOUT_FILENO, CLEAR_PARENT_OUTPUT_AREA);
    drain_terminal_output(libc::STDOUT_FILENO);
}

pub(crate) fn write_detach_terminal_reset(fd: RawFd, in_alt_screen: bool) {
    let esc = if in_alt_screen {
        terminal_restore_escape(true)
    } else {
        TERMINAL_RESTORE_NORMAL
    };
    let _ = write_all_fd(fd, esc);
}

pub(crate) fn write_detach_notice(fd: RawFd) {
    unsafe {
        let msg = b"\r\n[nono] Session detached.\r\n";
        libc::write(fd, msg.as_ptr().cast(), msg.len());
    }
}

pub(crate) fn terminal_restore_escape(clear_screen: bool) -> &'static [u8] {
    if clear_screen {
        TERMINAL_RESTORE_AND_CLEAR_ESCAPE
    } else {
        TERMINAL_RESTORE_ESCAPE
    }
}

fn drain_terminal_output(fd: RawFd) {
    // SAFETY: `isatty` only inspects the borrowed fd and does not take ownership.
    if unsafe { libc::isatty(fd) } != 1 {
        return;
    }

    loop {
        // SAFETY: `tcdrain` waits for queued terminal output on the borrowed fd.
        let ret = unsafe { libc::tcdrain(fd) };
        if ret == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            debug!("PTY proxy: terminal output drain failed: {}", err);
            break;
        }
    }
}

/// Wait briefly for, then consume, a late cursor-position reply on `fd`.
///
/// On final teardown an exiting TUI child may have just sent the terminal a
/// cursor-position query (`ESC[6n`); the terminal's reply (`ESC[<row>;<col>R`)
/// lands only after the child is gone, so nothing consumes it and it gets
/// pasted into the next shell prompt (e.g. `3;1R`).
///
/// Reads one byte at a time up to `max_wait`, matching the CPR grammar and
/// stopping at the terminator or the first byte that cannot belong to a reply —
/// so queued type-ahead (which fails the grammar) is left for the shell rather
/// than scanned for a stray `R`. Byte-at-a-time polling (not a single
/// `tcflush`) lets a reply that arrives fragmented over a slow link be waited
/// out without leaking its tail.
///
/// MUST run while the terminal is still in raw mode, so the reply — which has no
/// trailing newline — is readable. No-op when `fd` is not a terminal.
fn discard_late_terminal_input(fd: RawFd, max_wait: Duration) {
    // SAFETY: `isatty` only inspects the borrowed fd and does not take ownership.
    if unsafe { libc::isatty(fd) } != 1 {
        return;
    }
    // Make sure the forwarded query has actually been transmitted so the
    // terminal has a chance to reply before we wait for it.
    drain_terminal_output(fd);

    let deadline = Instant::now() + max_wait;
    let mut parse = CprReplyParse::NeedEsc;
    loop {
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => break,
        };
        let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: single-fd poll over the borrowed terminal fd.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready <= 0 || (pfd.revents & libc::POLLIN) == 0 {
            // Timed out, errored, or woke for a non-readable event (e.g. HUP):
            // there is nothing (more) to consume.
            break;
        }

        let mut byte = [0u8; 1];
        // SAFETY: reads a single byte into a stack buffer we own; `fd` is live.
        let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast::<libc::c_void>(), 1) };
        match n {
            // Keep reading while the byte extends a reply; stop once it is fully
            // drained or the byte is type-ahead (leaving the rest for the shell).
            1 if parse.step(byte[0]) => continue,
            1 => break,
            // EOF: nothing left to read.
            0 => break,
            // Negative: retry on EINTR, otherwise give up.
            _ => {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
        }
    }
}

/// If the queue is full or the write is interrupted, return `Ok(0)` so the
/// caller can handle other events and try again. Treat a successful OS write
/// of zero bytes as `WriteZero` to avoid retrying the same input forever.
fn try_write(fd: BorrowedFd<'_>, bytes: &[u8]) -> std::io::Result<usize> {
    match nix::unistd::write(fd, bytes) {
        Ok(0) => Err(std::io::ErrorKind::WriteZero.into()),
        Ok(n) => Ok(n),
        Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => Ok(0),
        Err(e) => Err(e.into()),
    }
}

fn write_all_fd(fd: RawFd, mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let written =
            unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
        if written > 0 {
            bytes = &bytes[written as usize..];
            continue;
        }

        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => wait_for_fd_writable(fd)?,
            _ => return Err(err),
        }
    }

    Ok(())
}

fn read_fd_once(fd: RawFd, buf: &mut [u8]) -> std::io::Result<ReadFdOutcome> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n > 0 {
            return Ok(ReadFdOutcome::Data(n as usize));
        }
        if n == 0 {
            return Ok(ReadFdOutcome::Eof);
        }

        let err = std::io::Error::last_os_error();
        match err.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => return Ok(ReadFdOutcome::Retry),
            _ => return Err(err),
        }
    }
}

fn wait_for_fd_writable(fd: RawFd) -> std::io::Result<()> {
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut pfd, 1, -1) };
        if ret > 0 {
            if pfd.revents & libc::POLLOUT != 0 {
                return Ok(());
            }
            if pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            continue;
        }
        if ret == 0 {
            continue;
        }

        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn is_socket_disconnect(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Connect to a running session's attach socket.
///
/// Used by `nono attach` to connect to the supervisor's PTY proxy.
pub fn connect_to_session(session_id: &str) -> Result<UnixStream> {
    let sock_path = crate::session::session_socket_path(session_id)?;

    if !sock_path.exists() {
        return Err(NonoError::SessionGone);
    }

    // Connect through the short symlinked path so `sun_path` stays in bounds
    let bind_path = crate::session::session_socket_bind_path(session_id)?;
    let mut stream = UnixStream::connect(&bind_path).map_err(|e| {
        if is_socket_disconnect(&e)
            || matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            )
        {
            return NonoError::SessionGone;
        }
        NonoError::ConfigParse(format!(
            "Failed to connect to session {} attach socket: {}",
            session_id, e
        ))
    })?;

    send_attach_handshake(&mut stream)?;
    Ok(stream)
}

pub fn request_session_detach(session_id: &str) -> Result<()> {
    let sock_path = crate::session::session_socket_path(session_id)?;

    if !sock_path.exists() {
        return Err(NonoError::SessionGone);
    }

    // Connect through the short symlinked path so `sun_path` stays in bounds
    let bind_path = crate::session::session_socket_bind_path(session_id)?;
    let mut stream = UnixStream::connect(&bind_path).map_err(|e| {
        if is_socket_disconnect(&e)
            || matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            )
        {
            return NonoError::SessionGone;
        }
        NonoError::ConfigParse(format!(
            "Failed to connect to session {} attach socket: {}",
            session_id, e
        ))
    })?;
    stream.write_all(&[ATTACH_REQUEST_DETACH]).map_err(|e| {
        if is_socket_disconnect(&e) {
            return NonoError::SessionGone;
        }
        NonoError::ConfigParse(format!("Failed to send detach request: {}", e))
    })?;
    wait_for_detach_ready(stream.as_raw_fd(), 1000)
}

/// Wait for the supervisor to accept an attach socket.
pub fn wait_for_attach_ready(sock_fd: RawFd, timeout_ms: i32) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd: sock_fd,
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };

    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "poll() error waiting for attach readiness: {}",
            std::io::Error::last_os_error()
        )));
    }
    if ret == 0 {
        return Err(NonoError::ConfigParse(
            "Timed out waiting for session attach".to_string(),
        ));
    }
    let mut ack = [0u8; 1];
    let n = unsafe { libc::read(sock_fd, ack.as_mut_ptr().cast::<libc::c_void>(), ack.len()) };
    if n != 1 {
        if pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            return Err(NonoError::SessionGone);
        }
        return Err(NonoError::ConfigParse(
            "Failed to confirm session attach readiness".to_string(),
        ));
    }

    match ack[0] {
        ATTACH_ACK_OK => Ok(()),
        ATTACH_ACK_BUSY => Err(NonoError::AttachBusy),
        ATTACH_ACK_DENIED => Err(NonoError::ConfigParse(
            "Session attach was rejected by supervisor".to_string(),
        )),
        _ => Err(NonoError::ConfigParse(
            "Received invalid attach acknowledgement from supervisor".to_string(),
        )),
    }
}

fn wait_for_detach_ready(sock_fd: RawFd, timeout_ms: i32) -> Result<()> {
    let mut pfd = libc::pollfd {
        fd: sock_fd,
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };

    let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if ret < 0 {
        return Err(NonoError::SandboxInit(format!(
            "poll() error waiting for detach acknowledgement: {}",
            std::io::Error::last_os_error()
        )));
    }
    if ret == 0 {
        return Err(NonoError::ConfigParse(
            "Timed out waiting for session detach acknowledgement".to_string(),
        ));
    }

    let mut ack = [0u8; 1];
    let n = unsafe { libc::read(sock_fd, ack.as_mut_ptr().cast::<libc::c_void>(), ack.len()) };
    if n != 1 {
        return Err(NonoError::ConfigParse(
            "Failed to confirm session detach acknowledgement".to_string(),
        ));
    }

    match ack[0] {
        ATTACH_ACK_OK => Ok(()),
        ATTACH_ACK_DENIED => Err(NonoError::ConfigParse(
            "Session detach was rejected by supervisor".to_string(),
        )),
        _ => Err(NonoError::ConfigParse(
            "Received invalid detach acknowledgement from supervisor".to_string(),
        )),
    }
}

fn create_attach_resize_pipe() -> i32 {
    let mut fds = [0i32; 2];
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if ret != 0 {
        return -1;
    }
    unsafe {
        libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK);
        libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
    }
    ATTACH_RESIZE_PIPE_READ.store(fds[0], Ordering::SeqCst);
    ATTACH_RESIZE_PIPE_WRITE.store(fds[1], Ordering::SeqCst);
    fds[0]
}

fn close_attach_resize_pipe() {
    let read_fd = ATTACH_RESIZE_PIPE_READ.swap(-1, Ordering::SeqCst);
    let write_fd = ATTACH_RESIZE_PIPE_WRITE.swap(-1, Ordering::SeqCst);
    if read_fd >= 0 {
        unsafe {
            libc::close(read_fd);
        }
    }
    if write_fd >= 0 {
        unsafe {
            libc::close(write_fd);
        }
    }
}

fn drain_attach_resize_pipe() {
    let read_fd = ATTACH_RESIZE_PIPE_READ.load(Ordering::SeqCst);
    if read_fd < 0 {
        return;
    }

    let mut buf = [0u8; 16];
    loop {
        let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            continue;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
}

extern "C" fn forward_attach_resize_signal(sig: libc::c_int) {
    if sig != libc::SIGWINCH {
        return;
    }
    let write_fd = ATTACH_RESIZE_PIPE_WRITE.load(Ordering::SeqCst);
    if write_fd >= 0 {
        unsafe {
            libc::write(write_fd, b"R".as_ptr().cast(), 1);
        }
    }
}

struct AttachResizeSignalGuard {
    previous_handler: SigHandler,
}

impl AttachResizeSignalGuard {
    fn install() -> Result<Self> {
        let read_fd = create_attach_resize_pipe();
        if read_fd < 0 {
            return Err(NonoError::SandboxInit(
                "Failed to create attach resize pipe".to_string(),
            ));
        }

        let previous_handler = unsafe {
            signal::signal(
                Signal::SIGWINCH,
                SigHandler::Handler(forward_attach_resize_signal),
            )
        }
        .map_err(|e| {
            close_attach_resize_pipe();
            NonoError::SandboxInit(format!("Failed to install attach SIGWINCH handler: {e}"))
        })?;

        Ok(Self { previous_handler })
    }

    fn read_fd(&self) -> RawFd {
        ATTACH_RESIZE_PIPE_READ.load(Ordering::SeqCst)
    }
}

impl Drop for AttachResizeSignalGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = signal::signal(Signal::SIGWINCH, self.previous_handler);
        }
        close_attach_resize_pipe();
    }
}

/// Attach to an already connected session socket.
pub fn attach_to_stream(stream: UnixStream, session_id: Option<&str>) -> Result<()> {
    let resize_socket = recv_attach_resize_socket(&stream)?;
    attach_to_stream_with_init(stream, resize_socket, session_id, || Ok(()))
}

/// Attach to an already connected session socket after running an init hook.
///
/// The init hook runs after the local terminal has entered raw mode but before
/// the attach loop starts, which is important for TUIs that probe the terminal
/// immediately when they are resumed.
///
/// `session_id`, when provided, is used to print a resume-command hint in the
/// post-detach notice so the user can reattach without hunting for the id.
pub fn attach_to_stream_with_init<F>(
    stream: UnixStream,
    resize_socket: Option<UnixDatagram>,
    session_id: Option<&str>,
    init: F,
) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    let sock_fd = stream.as_raw_fd();

    // Put our terminal in raw mode. We deliberately do NOT enter the alternate
    // screen here: the supervisor prepends the alt-screen entry escape to the
    // replay bytes when the child is actually using alt-screen (vim, htop,
    // etc.). For normal-mode sessions we leave the outer terminal in the
    // normal screen so its native scrollback and mouse-wheel behavior work.
    let saved_termios = set_terminal_raw();

    // Snoop outgoing bytes for alt-screen toggles so we can pick the right
    // restore escape on detach (see below).
    let mut alt_screen_tracker = AltScreenTracker::default();

    // Render any queued replay bytes before the child is resumed. This keeps
    // the restored screen and cursor state coherent before new live output
    // starts arriving from the PTY.
    drain_socket_replay(sock_fd, &mut alt_screen_tracker);

    let init_result = init();

    // Proxy I/O between our terminal and the socket
    let result = match init_result {
        Ok(()) => run_attach_loop(
            sock_fd,
            resize_socket.as_ref(),
            Some(timeouts::ATTACH_STDIN_DELAY),
            &mut alt_screen_tracker,
        ),
        Err(e) => Err(e),
    };

    // Restore the terminal. If the child was in alt-screen mode at detach
    // (vim, htop, …), the `\x1b[?1049l` exits the alt buffer and most
    // terminals restore the saved main-screen contents — exactly the
    // pre-attach view the user wants back. In that case we must NOT clear,
    // or we wipe that restored state. For normal-screen sessions we must
    // NOT send `\x1b[?1049l` at all: on VTE-based terminals (GNOME
    // Terminal, Tilix, etc.) an unsolicited alt-screen exit restores an
    // empty/uninitialized saved buffer, destroying the scrollback.
    let in_alt_screen = alt_screen_tracker.in_alt_screen;
    if !in_alt_screen {
        // Normal-screen: push the viewport into native scrollback via DEC
        // Scroll Up so the user can reach the full final session view by
        // scrolling back. Then restore terminal modes without touching the
        // alternate screen buffer.
        if let Some(winsize) = get_terminal_winsize()
            && winsize.ws_row > 0
        {
            let scroll_up = format!("\x1b[{}S", winsize.ws_row);
            let _ = write_all_fd(libc::STDOUT_FILENO, scroll_up.as_bytes());
        }
    }
    let _ = write_all_fd(
        libc::STDOUT_FILENO,
        if in_alt_screen {
            terminal_restore_escape(false)
        } else {
            TERMINAL_RESTORE_NORMAL
        },
    );
    if let Some(ref termios) = saved_termios {
        let _ = nix::sys::termios::tcsetattr(
            std::io::stdin(),
            nix::sys::termios::SetArg::TCSANOW,
            termios,
        );
    }

    // Keep stream alive until we're done
    drop(stream);

    if result.is_ok() {
        print_detach_notice(session_id);
    }

    result
}

/// Print the post-detach resume hint in dim/faint text on stderr.
///
/// Uses ANSI SGR 2 ("faint") so the notice renders as a lighter gray than the
/// terminal's default foreground, keeping the detach confirmation unobtrusive
/// while still giving the user the exact command to reattach.
fn print_detach_notice(session_id: Option<&str>) {
    use std::io::IsTerminal;

    let stderr = std::io::stderr();
    let use_color = stderr.is_terminal();
    let (dim, reset) = if use_color {
        ("\x1b[2m", "\x1b[0m")
    } else {
        ("", "")
    };
    // Leading blank line — when we didn't clear the screen on detach (the
    // alt-screen → pre-attach-main-screen restoration path), this keeps the
    // notice from landing on the same row as the last line of restored
    // content. Harmless in the cleared-screen case (just an empty first row).
    match session_id {
        Some(id) => {
            eprintln!();
            eprintln!("{dim}Resume this session with:{reset}");
            eprintln!("{dim}  nono attach {id}{reset}");
        }
        None => {
            eprintln!();
            eprintln!("{dim}Detached from session.{reset}");
        }
    }
}

/// Connect to a running session's attach socket and proxy I/O.
///
/// Retries once on transient socket disconnects (e.g. the supervisor was
/// mid-shutdown when we connected) to give a clean "session exited" message
/// instead of a raw "Broken pipe" error.
pub fn attach_to_session(session_id: &str) -> Result<()> {
    attach_to_session_with_ready(session_id, || {})
}

/// Attach and invoke `on_ready` only after the supervisor accepted this client
/// as its active writer. nono-console uses this boundary to avoid announcing a
/// WebSocket attachment before the underlying writer slot is actually held.
pub fn attach_to_session_with_ready<F>(session_id: &str, on_ready: F) -> Result<()>
where
    F: FnOnce(),
{
    let stream = match connect_to_session(session_id) {
        Err(NonoError::SessionGone) => {
            // The supervisor may have been mid-shutdown. Wait briefly and
            // retry once so we can distinguish "exited just now" from a
            // persistent problem.
            std::thread::sleep(timeouts::ATTACH_RETRY_DELAY);
            connect_to_session(session_id)?
        }
        other => other?,
    };
    wait_for_attach_ready(stream.as_raw_fd(), timeouts::pty_attach_timeout_ms())?;
    on_ready();
    attach_to_stream(stream, Some(session_id))
}

/// Run the attach client I/O loop.
fn run_attach_loop(
    sock_fd: RawFd,
    resize_socket: Option<&UnixDatagram>,
    stdin_delay: Option<Duration>,
    alt_screen_tracker: &mut AltScreenTracker,
) -> Result<()> {
    let resize_signal_guard = if resize_socket.is_some() {
        Some(AttachResizeSignalGuard::install()?)
    } else {
        None
    };
    let mut pfds = [
        libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: sock_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: resize_signal_guard
                .as_ref()
                .map_or(-1, AttachResizeSignalGuard::read_fd),
            events: libc::POLLIN,
            revents: 0,
        },
    ];

    let mut buf = [0u8; 4096];
    let stdin_deadline = stdin_delay.and_then(|delay| std::time::Instant::now().checked_add(delay));
    let mut last_winsize = get_terminal_winsize();

    loop {
        if let Some(deadline) = stdin_deadline
            && std::time::Instant::now() < deadline
        {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            let timeout_ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            let mut warmup_pfd = libc::pollfd {
                fd: sock_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ret = unsafe { libc::poll(&mut warmup_pfd, 1, timeout_ms) };
            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(NonoError::SandboxInit(format!(
                    "poll() error in attach warm-up: {}",
                    err
                )));
            }
            if warmup_pfd.revents & libc::POLLIN != 0 {
                match read_fd_once(sock_fd, &mut buf) {
                    Ok(ReadFdOutcome::Data(n)) => {
                        if let Err(err) = write_stdout_tracked(alt_screen_tracker, &buf[..n]) {
                            return Err(NonoError::SandboxInit(format!(
                                "attach stdout write failed: {}",
                                err
                            )));
                        }
                    }
                    Ok(ReadFdOutcome::Eof) => break,
                    Ok(ReadFdOutcome::Retry) => continue,
                    Err(err) if is_socket_disconnect(&err) => break,
                    Err(err) => {
                        return Err(NonoError::SandboxInit(format!(
                            "attach socket read failed: {}",
                            err
                        )));
                    }
                }
            }
            if warmup_pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                info!("PTY attach client observed attach socket close during warm-up");
                break;
            }
            continue;
        }

        // SAFETY: pfds is a valid array on the stack
        let ret = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 250) };

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(NonoError::SandboxInit(format!(
                "poll() error in attach loop: {}",
                err
            )));
        }

        // stdin → socket (user input)
        if pfds[0].revents & libc::POLLIN != 0 {
            match read_fd_once(libc::STDIN_FILENO, &mut buf) {
                Ok(ReadFdOutcome::Data(n)) => {
                    if let Err(err) = write_all_fd(sock_fd, &buf[..n]) {
                        if is_socket_disconnect(&err) {
                            info!("PTY attach client socket disconnected while writing stdin");
                            break;
                        }
                        return Err(NonoError::SandboxInit(format!(
                            "attach socket write failed: {}",
                            err
                        )));
                    }
                }
                Ok(ReadFdOutcome::Eof) => {
                    info!("PTY attach client stdin reached EOF");
                    break;
                }
                Ok(ReadFdOutcome::Retry) => continue,
                Err(err) => {
                    return Err(NonoError::SandboxInit(format!(
                        "attach stdin read failed: {}",
                        err
                    )));
                }
            }
        }

        // socket → stdout (child output)
        if pfds[1].revents & libc::POLLIN != 0 {
            match read_fd_once(sock_fd, &mut buf) {
                Ok(ReadFdOutcome::Data(n)) => {
                    if let Err(err) = write_stdout_tracked(alt_screen_tracker, &buf[..n]) {
                        return Err(NonoError::SandboxInit(format!(
                            "attach stdout write failed: {}",
                            err
                        )));
                    }
                }
                Ok(ReadFdOutcome::Eof) => {
                    info!("PTY attach client observed attach socket EOF");
                    break;
                }
                Ok(ReadFdOutcome::Retry) => continue,
                Err(err) if is_socket_disconnect(&err) => {
                    info!(
                        "PTY attach client observed attach socket disconnect: {}",
                        err
                    );
                    break;
                }
                Err(err) => {
                    return Err(NonoError::SandboxInit(format!(
                        "attach socket read failed: {}",
                        err
                    )));
                }
            }
        }

        // Connection closed
        if pfds[1].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            info!("PTY attach client observed POLLHUP/POLLERR on attach socket");
            break;
        }

        if pfds[2].revents & libc::POLLIN != 0 {
            drain_attach_resize_pipe();
            if let Some(socket) = resize_socket
                && let Some(winsize) = get_terminal_winsize()
            {
                let changed = last_winsize
                    .map(|last| last.ws_row != winsize.ws_row || last.ws_col != winsize.ws_col)
                    .unwrap_or(true);
                if changed {
                    let _ = send_attach_resize(socket, winsize);
                    last_winsize = Some(winsize);
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    mod backpressure;
    use super::remote_terminal_restore_escape;

    #[test]
    fn screen_model_reports_terminal_notifications() {
        use crate::terminal_capture::events::NotificationKind;
        let mut screen = ScreenState::new(24, 80);
        screen.apply_bytes(b"done\x07");
        screen.apply_bytes(b"\x1b]9;build finished\x07");
        screen.apply_bytes(b"\x1b]9;4;1;50\x07");
        screen.apply_bytes(b"\x1b]777;notify;title;body\x1b\\");
        screen.apply_bytes(b"\x1b]0;window title\x07");
        assert_eq!(
            screen.take_notifications(),
            vec![
                NotificationKind::Bell,
                NotificationKind::Osc9,
                NotificationKind::Osc777
            ]
        );
        assert!(screen.take_notifications().is_empty());
    }
    use super::{
        ATTACH_HANDSHAKE_MAGIC, ATTACH_REQUEST_ATTACH, ATTACH_SCREEN_ENTER_ESCAPE,
        AltScreenTracker, AttachedClient, CprReplyParse, DEFAULT_DETACH_SEQUENCE,
        ERASE_NATIVE_SCROLLBACK, PtyProxy, ReadFdOutcome, ScreenState, TERMINAL_RESTORE_NORMAL,
        approval_frame, decode_attach_handshake, discard_late_terminal_input,
        encode_attach_request_frame, nonzero_screen_dimension, read_fd_once,
        select_attach_replay_bytes, terminal_restore_escape, write_all_fd,
    };
    use nix::libc;
    use nix::pty::{OpenptyResult, Winsize, openpty};
    use nix::sys::termios::{LocalFlags, SpecialCharacterIndices, Termios, tcgetattr};
    use nix::unistd::tcgetpgrp;
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn discard_late_terminal_input_drains_pending_query_reply() {
        let OpenptyResult { master, slave } = raw_mode_pty();

        // Simulate the terminal answering a child's `ESC[6n` cursor-position
        // query after the child has gone: the reply lands in the input queue.
        nix::unistd::write(&master, b"\x1b[3;1R").expect("write reply");

        discard_late_terminal_input(slave.as_raw_fd(), Duration::from_millis(500));

        // Nothing should remain queued for the next reader (the shell).
        let mut pfd = libc::pollfd {
            fd: slave.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: single-fd poll over the borrowed slave fd.
        let pending = unsafe { libc::poll(&mut pfd, 1, 50) };
        assert_eq!(pending, 0, "terminal input queue should have been drained");
    }

    /// Open a pty whose slave is in raw mode, mirroring the terminal state at
    /// teardown where `discard_late_terminal_input` must run.
    fn raw_mode_pty() -> OpenptyResult {
        use nix::sys::termios::{SetArg, cfmakeraw, tcgetattr, tcsetattr};

        let ws: Option<Winsize> = None;
        let pair = openpty(ws.as_ref(), None).expect("openpty");
        let mut attrs = tcgetattr(&pair.slave).expect("tcgetattr");
        cfmakeraw(&mut attrs);
        tcsetattr(&pair.slave, SetArg::TCSANOW, &attrs).expect("tcsetattr");
        pair
    }

    #[test]
    fn discard_late_terminal_input_preserves_type_ahead_behind_reply() {
        let OpenptyResult { master, slave } = raw_mode_pty();

        // The reply, immediately followed by a byte the user typed ahead.
        nix::unistd::write(&master, b"\x1b[3;1Rx").expect("write reply + type-ahead");

        discard_late_terminal_input(slave.as_raw_fd(), Duration::from_millis(500));

        // Stopping at `R` must leave the typed `x` for the shell to read.
        let mut buf = [0u8; 8];
        let n = nix::unistd::read(&slave, &mut buf).expect("read leftover");
        assert_eq!(
            &buf[..n],
            b"x",
            "type-ahead behind the reply must be preserved"
        );
    }

    #[test]
    fn discard_late_terminal_input_waits_out_fragmented_reply() {
        let OpenptyResult { master, slave } = raw_mode_pty();

        // Deliver the reply in two fragments, as a slow/network tty might: a bare
        // `tcflush` on the first `poll` wake would clear the head and leak the
        // tail. Re-polling per byte must wait out the whole sequence.
        //
        // The writer borrows the master fd rather than owning it: `master` must
        // stay open in this thread, otherwise closing it would raise `POLLHUP`
        // on the slave and the final drained-queue poll would spuriously wake.
        let master_fd = master.as_raw_fd();
        let writer = thread::spawn(move || {
            // SAFETY: `master` outlives this thread (joined below before drop).
            let m = unsafe { std::os::fd::BorrowedFd::borrow_raw(master_fd) };
            nix::unistd::write(m, b"\x1b[3;").expect("write head");
            thread::sleep(Duration::from_millis(20));
            nix::unistd::write(m, b"1R").expect("write tail");
        });

        discard_late_terminal_input(slave.as_raw_fd(), Duration::from_secs(2));
        writer.join().expect("writer thread");

        let mut pfd = libc::pollfd {
            fd: slave.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: single-fd poll over the borrowed slave fd.
        let pending = unsafe { libc::poll(&mut pfd, 1, 50) };
        assert_eq!(
            pending, 0,
            "fragmented reply should have been fully consumed"
        );
    }

    #[test]
    fn discard_late_terminal_input_preserves_type_ahead_with_no_reply() {
        let OpenptyResult { master, slave } = raw_mode_pty();

        // No reply pending, only type-ahead. Grammar matching bails on the first
        // non-reply byte rather than scanning ahead for a stray `R`.
        nix::unistd::write(&master, b"xRy").expect("write type-ahead");

        discard_late_terminal_input(slave.as_raw_fd(), Duration::from_millis(500));

        let mut buf = [0u8; 8];
        let n = nix::unistd::read(&slave, &mut buf).expect("read leftover");
        assert_eq!(&buf[..n], b"Ry", "non-reply type-ahead must be preserved");
    }

    /// Feed `queue` through the grammar exactly as the drain loop does and
    /// return how many bytes it consumes — lets the grammar be tested PTY-free.
    fn bytes_consumed_by_drain(queue: &[u8]) -> usize {
        let mut parse = CprReplyParse::NeedEsc;
        let mut consumed = 0;
        for &byte in queue {
            consumed += 1;
            if !parse.step(byte) {
                break;
            }
        }
        consumed
    }

    #[test]
    fn cpr_grammar_stops_at_reply_end_or_type_ahead() {
        // A well-formed reply is consumed through `R`; bytes after it remain.
        assert_eq!(bytes_consumed_by_drain(b"\x1b[3;1R"), 6);
        assert_eq!(bytes_consumed_by_drain(b"\x1b[12;240Rls\n"), 9);
        // Type-ahead is not scanned for a stray `R`: matching stops at the first
        // byte that cannot belong to a reply.
        assert_eq!(bytes_consumed_by_drain(b"xRy"), 1);
        assert_eq!(bytes_consumed_by_drain(b"\x1b[3Xrest"), 4);
    }

    fn build_test_proxy_with_master(master: OwnedFd, sequence: &[u8]) -> PtyProxy {
        let temp_dir = tempfile::tempdir_in("/tmp").expect("short socket directory");
        let attach_path = temp_dir.path().join("attach.sock");
        let attach_listener = UnixListener::bind(&attach_path).expect("bind attach socket");

        PtyProxy {
            master,
            session_id: "test-session".to_string(),
            attach_listener,
            attach_path,
            client: None,
            resize_notifier: None,
            saved_termios: None,
            scrollback: VecDeque::new(),
            screen: ScreenState::new(24, 80),
            approval_view: crate::approval_status::ApprovalView::default(),
            show_approval_view: true,
            capture: None,
            client_label: "local".to_string(),
            attach_count: 0,
            capture_stop_requested: false,
            detach_sequence: sequence.to_vec(),
            pending_detach_match_len: 0,
            pending_detach_escape: Vec::new(),
            input: Default::default(),
            written: 0,
            detach_requested: false,
            suspension_requested: false,
            interrupt_requested: None,
            quit_requested: None,
        }
    }

    fn build_test_proxy(sequence: &[u8]) -> PtyProxy {
        let dup_fd = unsafe { libc::dup(libc::STDIN_FILENO) };
        assert!(dup_fd >= 0);
        let master = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        build_test_proxy_with_master(master, sequence)
    }

    fn build_test_proxy_with_terminal(sequence: &[u8]) -> PtyProxy {
        let mut proxy = build_test_proxy(sequence);
        proxy.client = Some(AttachedClient::terminal(
            libc::STDIN_FILENO,
            libc::STDOUT_FILENO,
        ));
        proxy
    }

    /// A proxy over a real pty.
    fn build_test_proxy_over_pty(sequence: &[u8]) -> (PtyProxy, OwnedFd) {
        let OpenptyResult { master, slave } = openpty(None, None).expect("openpty");
        (build_test_proxy_with_master(master, sequence), slave)
    }

    fn build_test_proxy_over_pty_with_terminal(sequence: &[u8]) -> (PtyProxy, OwnedFd) {
        let (mut proxy, slave) = build_test_proxy_over_pty(sequence);
        proxy.client = Some(AttachedClient::terminal(
            libc::STDIN_FILENO,
            libc::STDOUT_FILENO,
        ));
        (proxy, slave)
    }

    /// The peer end is dropped.
    fn attach_socket_client(proxy: &mut PtyProxy) {
        let (client, _) = UnixStream::pair().expect("socketpair");
        proxy.client = Some(AttachedClient::socket(OwnedFd::from(client)));
    }

    fn approval_pending()
    -> std::collections::BTreeMap<uuid::Uuid, crate::approval_status::PendingApproval> {
        let request = nono::ApprovalRequest::Network {
            request_id: "approval-view-test".into(),
            host: "api.example.com".into(),
            port: 443,
            protocol: "tcp".into(),
            resolved_ips: vec![],
            reason: None,
            child_pid: 42,
            session_id: "test-session".into(),
        };
        std::collections::BTreeMap::from([(
            uuid::Uuid::new_v4(),
            crate::approval_status::PendingApproval::new(
                "platform",
                &request,
                Duration::from_secs(60),
                true,
            ),
        )])
    }

    fn client_output(client: &mut UnixStream) -> Vec<u8> {
        client.set_nonblocking(true).expect("nonblocking client");
        let mut bytes = Vec::new();
        let result = client.read_to_end(&mut bytes);
        assert!(
            result.is_ok() || result.is_err_and(|err| err.kind() == std::io::ErrorKind::WouldBlock)
        );
        bytes
    }

    #[test]
    fn approval_view_collects_output_and_restores_both_agent_screen_modes() {
        for alternate in [false, true] {
            let (master, mut agent) = UnixStream::pair().expect("agent stream");
            let mut proxy =
                build_test_proxy_with_master(master.into(), DEFAULT_DETACH_SEQUENCE.as_slice());
            let (client, mut user) = UnixStream::pair().expect("client stream");
            proxy.client = Some(AttachedClient::socket(client.into()));
            let mut terminal = ScreenState::new(24, 80);
            let initial: &[u8] = if alternate {
                b"\x1b[?1049h\x1b[3;18r\x1b[?6h\x1b[2;4Hagent before"
            } else {
                b"\x1b[3;18r\x1b[?6h\x1b[2;4Hagent before"
            };
            agent.write_all(initial).expect("agent output");
            assert!(proxy.proxy_master_to_client());
            terminal.apply_bytes(&client_output(&mut user));

            let pending = approval_pending();
            let later = Instant::now() + Duration::from_secs(1);
            proxy.update_approval_view(&pending, later);
            terminal.apply_bytes(&client_output(&mut user));
            assert!(
                terminal
                    .render_plaintext()
                    .contains("Waiting for platform approval")
            );

            agent
                .write_all(b"\x1b[4;20r\x1b[?6h\x1b[2J\x1b[5;6Hagent after")
                .expect("agent update");
            assert!(proxy.proxy_master_to_client());
            assert!(
                client_output(&mut user).is_empty(),
                "agent cannot overwrite approval"
            );
            assert!(proxy.screen.render_plaintext().contains("agent after"));
            assert!(!proxy.screen.render_plaintext().contains("Approval"));

            proxy.update_approval_view(&std::collections::BTreeMap::new(), later);
            terminal.apply_bytes(&client_output(&mut user));
            assert_eq!(terminal.render_plaintext(), proxy.screen.render_plaintext());
            assert_eq!(terminal.alternate_screen_active(), alternate);
            let next = b"\x1b[Hnext agent frame\r\ncontinued";
            terminal.apply_bytes(next);
            proxy.screen.apply_bytes(next);
            assert_eq!(
                terminal.render_plaintext(),
                proxy.screen.render_plaintext(),
                "agent drawing keeps its scroll region and origin mode"
            );
        }
    }

    #[test]
    fn disabled_approval_view_keeps_relaying_agent_input_and_output() {
        let (master, mut agent) = UnixStream::pair().expect("agent stream");
        let mut proxy =
            build_test_proxy_with_master(master.into(), DEFAULT_DETACH_SEQUENCE.as_slice());
        let (client, mut user) = UnixStream::pair().expect("client stream");
        proxy.client = Some(AttachedClient::socket(client.into()));
        proxy.show_approval_view = false;

        let pending = approval_pending();
        proxy.update_approval_view(&pending, Instant::now() + Duration::from_secs(1));
        assert!(proxy.approval_view.frame.is_none());
        assert!(client_output(&mut user).is_empty());

        agent.write_all(b"agent output").expect("agent output");
        assert!(proxy.proxy_master_to_client());
        assert_eq!(client_output(&mut user), b"agent output");

        user.write_all(b"x").expect("user input");
        assert!(proxy.proxy_client_to_master());
        assert_eq!(client_output(&mut agent), b"x");
    }

    #[test]
    fn approval_view_consumes_input_and_escape_restores_agent_without_deciding() {
        let (master, mut agent) = UnixStream::pair().expect("agent stream");
        let mut proxy =
            build_test_proxy_with_master(master.into(), DEFAULT_DETACH_SEQUENCE.as_slice());
        let (client, mut user) = UnixStream::pair().expect("client stream");
        proxy.client = Some(AttachedClient::socket(client.into()));
        let pending = approval_pending();
        let later = Instant::now() + Duration::from_secs(1);
        proxy.update_approval_view(&pending, later);
        let _ = client_output(&mut user);
        user.write_all(b"yes\r").expect("view input");
        assert!(proxy.proxy_client_to_master());
        agent.set_nonblocking(true).expect("nonblocking agent");
        let mut buf = [0; 32];
        assert_eq!(
            agent
                .read(&mut buf)
                .expect_err("input must not reach agent")
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
        user.write_all(b"\x1b").expect("dismiss");
        assert!(proxy.proxy_client_to_master());
        assert!(proxy.approval_view.frame.is_none());
        proxy.update_approval_view(&pending, later);
        assert!(proxy.approval_view.frame.is_none());
        user.write_all(b"hello").expect("agent input");
        assert!(proxy.proxy_client_to_master());
        assert_eq!(agent.read(&mut buf).expect("agent receives input"), 5);
        assert_eq!(&buf[..5], b"hello");
    }

    #[test]
    fn approval_frame_clips_styled_wide_text_and_tiny_terminals() {
        for size in [(24, 80), (8, 30), (1, 1)] {
            let mut terminal = ScreenState::new(size.0 as usize, size.1 as usize);
            let text = format!("Approval\n\x1b[31m{}\x1b[0m\nEsc: return", "界".repeat(200));
            terminal.apply_bytes(&approval_frame(&text, size));
            assert!(terminal.render_plaintext().starts_with(if size.1 == 1 {
                "A"
            } else {
                "Approval"
            }));
        }
    }

    #[test]
    fn approval_view_resizes_without_agent_output_and_shows_again_on_reattach() {
        let (mut proxy, _slave) = build_test_proxy_over_pty(&DEFAULT_DETACH_SEQUENCE);
        let (client, mut user) = UnixStream::pair().expect("client stream");
        proxy.client = Some(AttachedClient::socket(client.into()));
        let pending = approval_pending();
        let later = Instant::now() + Duration::from_secs(1);
        proxy.update_approval_view(&pending, later);
        let _ = client_output(&mut user);
        let size = Winsize {
            ws_row: 8,
            ws_col: 30,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: master is a live PTY descriptor and size is a valid winsize.
        assert_eq!(
            unsafe { libc::ioctl(proxy.master.as_raw_fd(), libc::TIOCSWINSZ, &size) },
            0
        );
        proxy.update_approval_view(&pending, later);
        assert_eq!(proxy.approval_view.size, (8, 30));
        let mut terminal = ScreenState::new(8, 30);
        terminal.apply_bytes(&client_output(&mut user));
        assert!(terminal.render_plaintext().contains("Esc: return"));
        proxy.approval_view.dismiss();
        proxy.update_approval_view(&pending, later);
        assert!(proxy.approval_view.frame.is_none());
        let _ = proxy.detach();
        let (client, mut reattached) = UnixStream::pair().expect("reattached stream");
        proxy.client = Some(AttachedClient::socket(client.into()));
        proxy.update_approval_view(&pending, later);
        assert!(proxy.approval_view.frame.is_some());
        let mut terminal = ScreenState::new(8, 30);
        terminal.apply_bytes(&client_output(&mut reattached));
        assert!(terminal.render_plaintext().contains("Approval"));
    }

    fn edit_slave_termios(slave: &OwnedFd, edit: impl FnOnce(&mut Termios)) {
        let mut attrs = tcgetattr(slave).expect("tcgetattr slave");
        edit(&mut attrs);
        nix::sys::termios::tcsetattr(slave, nix::sys::termios::SetArg::TCSANOW, &attrs)
            .expect("tcsetattr slave");
    }

    #[test]
    fn remote_restore_clears_normal_viewport_and_retains_scrollback() {
        let mut parser = vt100::Parser::new(
            nonzero_screen_dimension(6),
            nonzero_screen_dimension(30),
            30,
        );
        parser.process(b"foo\r\nbar\x1b[41m\x1b[2;4r\x1b[?6h");
        parser.process(&remote_terminal_restore_escape(false, 6));
        assert_eq!(parser.screen().contents(), "");
        assert_eq!(parser.screen().cursor_position(), (0, 0));
        assert!(!parser.screen().alternate_screen());
        parser.process(b"Detached\r\n$ ");
        assert_eq!(parser.screen().contents(), "Detached\n$ ");
        parser.screen_mut().set_scrollback(6);
        assert!(parser.screen().contents().contains("foo"));
        assert!(parser.screen().contents().contains("bar"));
    }

    #[test]
    fn remote_restore_moves_saved_banner_out_of_the_prompt_area() {
        let mut parser = vt100::Parser::new(
            nonzero_screen_dimension(6),
            nonzero_screen_dimension(30),
            30,
        );
        parser.process(b"$ nono remote connect\r\nconnected\r\ndetach keys\r\n");
        // Reproduce a saved cursor above the connection banner. Restoring only
        // the alternate buffer would put the next prompt over that banner.
        parser.process(b"\x1b[H");
        parser.process(b"\x1b[?1049h\x1b[2J\x1b[Hfoo\r\nbar");
        parser.process(&remote_terminal_restore_escape(true, 6));
        assert!(!parser.screen().alternate_screen());
        assert_eq!(parser.screen().contents(), "");
        assert_eq!(parser.screen().cursor_position(), (0, 0));
        parser.process(b"Detached\r\n$ ");
        assert_eq!(parser.screen().contents(), "Detached\n$ ");
        parser.screen_mut().set_scrollback(6);
        assert!(parser.screen().contents().contains("$ nono remote connect"));
        assert!(parser.screen().contents().contains("connected"));
        assert!(parser.screen().contents().contains("detach keys"));
    }

    #[test]
    fn terminal_restore_escape_disables_mouse_modes() {
        let esc = std::str::from_utf8(terminal_restore_escape(false)).unwrap_or("");
        for mode in ["1000", "1002", "1003", "1005", "1006", "1015"] {
            assert!(esc.contains(&format!("\u{1b}[?{mode}l")));
        }
        assert!(esc.contains("\u{1b}[?1049l"));
    }

    #[test]
    fn terminal_restore_escape_disables_keyboard_enhancement_modes() {
        let esc = std::str::from_utf8(terminal_restore_escape(false)).unwrap_or("");
        assert!(esc.contains("\u{1b}[<u"));
        for mode in ["0", "1", "2", "3", "4", "6", "7"] {
            assert!(esc.contains(&format!("\u{1b}[>{mode}n")));
        }
    }

    #[test]
    fn terminal_restore_escape_can_clear_screen() {
        let esc = std::str::from_utf8(terminal_restore_escape(true)).unwrap_or("");
        assert!(esc.ends_with("\u{1b}[2J\u{1b}[H"));
    }

    #[test]
    fn terminal_restore_normal_omits_alt_screen_exit() {
        let esc = std::str::from_utf8(TERMINAL_RESTORE_NORMAL).unwrap_or("");
        assert!(
            !esc.contains("\u{1b}[?1049l"),
            "normal-mode restore must not exit alternate screen"
        );
        assert!(
            !esc.contains("\u{1b}[2J"),
            "normal-mode restore must not clear screen"
        );
        for mode in ["1000", "1002", "1003", "1005", "1006", "1015"] {
            assert!(
                esc.contains(&format!("\u{1b}[?{mode}l")),
                "normal-mode restore must still disable mouse mode {mode}"
            );
        }
    }

    #[test]
    fn screen_plaintext_includes_raw_scrollback_for_diagnostics() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        proxy.record_output(
            b"Failed to extract bundled package: Error: EPERM: operation not permitted, mkdir '/tmp/copilot/pkg/darwin-arm64'\r\n",
        );

        let text = proxy.screen_plaintext();
        assert!(text.contains("EPERM: operation not permitted"));
        assert!(text.contains("mkdir '/tmp/copilot/pkg/darwin-arm64'"));
    }

    #[test]
    fn cursor_column_nonzero_after_output_without_trailing_newline() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        proxy.record_output(b"hello");
        let (_row, col) = proxy.screen.cursor_position();
        assert!(
            col > 0,
            "cursor column should be > 0 after output without a trailing newline"
        );
    }

    #[test]
    fn cursor_column_zero_after_output_with_trailing_newline() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        proxy.record_output(b"hello\r\n");
        let (_row, col) = proxy.screen.cursor_position();
        assert_eq!(
            col, 0,
            "cursor column should be 0 after output ending with a newline"
        );
    }

    #[test]
    fn drain_master_output_captures_tail_before_parent_prompt() {
        let (master_reader, mut master_writer) = UnixStream::pair().expect("socket pair");
        master_writer
            .write_all(b"final child stderr line\r\n")
            .expect("write PTY output");
        drop(master_writer);
        let master = unsafe { OwnedFd::from_raw_fd(master_reader.into_raw_fd()) };
        let mut proxy = build_test_proxy_with_master(master, &DEFAULT_DETACH_SEQUENCE);

        proxy.drain_master_output(Duration::from_millis(10));

        assert!(proxy.screen_plaintext().contains("final child stderr line"));
    }

    #[test]
    fn relay_ready_master_output_once_forwards_pending_output() {
        let (master_reader, mut master_writer) = UnixStream::pair().expect("socket pair");
        master_writer
            .write_all(b"pending child stderr line\r\n")
            .expect("write PTY output");
        let master = unsafe { OwnedFd::from_raw_fd(master_reader.into_raw_fd()) };
        let mut proxy = build_test_proxy_with_master(master, &DEFAULT_DETACH_SEQUENCE);

        proxy.relay_ready_master_output_once();

        assert!(
            proxy
                .screen_plaintext()
                .contains("pending child stderr line")
        );
    }

    #[test]
    fn relay_ready_master_output_once_processes_one_chunk() {
        let (master_reader, mut master_writer) = UnixStream::pair().expect("socket pair");
        let output = vec![b'x'; 8192];
        master_writer.write_all(&output).expect("write PTY output");
        let master = unsafe { OwnedFd::from_raw_fd(master_reader.into_raw_fd()) };
        let mut proxy = build_test_proxy_with_master(master, &DEFAULT_DETACH_SEQUENCE);

        proxy.relay_ready_master_output_once();

        assert!(!proxy.scrollback.is_empty());
        assert!(proxy.scrollback.len() < output.len());
    }

    #[test]
    fn attach_request_frame_prefixes_request_byte_and_valid_handshake() {
        let winsize = nix::pty::Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let frame = encode_attach_request_frame(Some(winsize));

        assert_eq!(frame[0], ATTACH_REQUEST_ATTACH);
        assert_eq!(&frame[1..5], ATTACH_HANDSHAKE_MAGIC.as_slice());
        let handshake: [u8; 8] = frame[1..].try_into().expect("fixed-size handshake");
        let decoded = decode_attach_handshake(&handshake).expect("valid handshake");
        assert_eq!(decoded.ws_row, winsize.ws_row);
        assert_eq!(decoded.ws_col, winsize.ws_col);
    }

    fn with_alt_prefix(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ATTACH_SCREEN_ENTER_ESCAPE.len() + body.len());
        out.extend_from_slice(ATTACH_SCREEN_ENTER_ESCAPE);
        out.extend_from_slice(body);
        out
    }

    fn with_normal_prefix(body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ERASE_NATIVE_SCROLLBACK.len() + body.len());
        out.extend_from_slice(ERASE_NATIVE_SCROLLBACK);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn attach_replay_prepends_alt_screen_escape_for_alternate_screen() {
        let replay = select_attach_replay_bytes(
            true,
            true,
            b"raw".to_vec(),
            b"rendered".to_vec(),
            "visible text",
        );
        assert_eq!(replay, with_alt_prefix(b"rawrendered"));
        assert!(!replay.starts_with(ERASE_NATIVE_SCROLLBACK));
    }

    #[test]
    fn attach_replay_uses_retained_alt_entry_to_save_the_child_normal_screen() {
        let raw = b"shell prompt\r\n\x1b[?1049hless contents";
        let replay = select_attach_replay_bytes(
            true,
            true,
            raw.to_vec(),
            b"rendered less".to_vec(),
            "less contents",
        );

        let mut expected = raw.to_vec();
        expected.extend_from_slice(b"rendered less");
        assert_eq!(replay, expected);
        assert!(!replay.starts_with(ATTACH_SCREEN_ENTER_ESCAPE));
    }

    #[test]
    fn alt_screen_tracker_follows_single_chunk_toggles() {
        let mut tracker = AltScreenTracker::default();
        tracker.observe(b"hello");
        assert!(!tracker.in_alt_screen);
        tracker.observe(b"\x1b[?1049h");
        assert!(tracker.in_alt_screen);
        tracker.observe(b"\x1b[?1049l");
        assert!(!tracker.in_alt_screen);
    }

    #[test]
    fn alt_screen_tracker_handles_split_escape_across_chunks() {
        let mut tracker = AltScreenTracker::default();
        // Split `\x1b[?1049h` (7 bytes) into two reads.
        tracker.observe(b"\x1b[?1");
        assert!(!tracker.in_alt_screen);
        tracker.observe(b"049h");
        assert!(tracker.in_alt_screen);
        // And the exit, split differently.
        tracker.observe(b"\x1b[?10");
        assert!(tracker.in_alt_screen);
        tracker.observe(b"49l");
        assert!(!tracker.in_alt_screen);
    }

    #[test]
    fn alt_screen_tracker_ignores_other_escape_sequences() {
        let mut tracker = AltScreenTracker::default();
        tracker.observe(b"\x1b[2J\x1b[H\x1b[?25h\x1b[?1049h");
        assert!(tracker.in_alt_screen);
        tracker.observe(b"\x1b[?47l\x1b[?25l");
        assert!(
            tracker.in_alt_screen,
            "unrelated ?47l must not toggle the 1049 state"
        );
    }

    #[test]
    fn attach_replay_emits_only_raw_history_for_normal_screen() {
        // Appending the rendered snapshot after raw_scrollback duplicates the
        // last screenful in the outer terminal's native scrollback, because
        // vt100's state_formatted paints with scrolling writes. For
        // normal-screen mode the raw history is authoritative on its own.
        let replay = select_attach_replay_bytes(
            false,
            true,
            b"raw".to_vec(),
            b"rendered".to_vec(),
            "visible text",
        );
        assert_eq!(replay, with_normal_prefix(b"raw"));
        assert!(!replay.starts_with(ATTACH_SCREEN_ENTER_ESCAPE));
    }

    #[test]
    fn attach_replay_erases_native_scrollback_before_normal_replay() {
        // Prevents the "poem-twice" regression where reattaching to a session
        // whose output the user already saw live during a previous attach
        // leaves two copies in the outer terminal's native scrollback.
        let replay = select_attach_replay_bytes(false, true, b"raw".to_vec(), Vec::new(), "");
        assert!(replay.starts_with(ERASE_NATIVE_SCROLLBACK));
    }

    #[test]
    fn attach_replay_skips_scrollback_erase_when_session_has_no_history() {
        // First-attach-before-any-output case: don't erase the user's
        // pre-session shell scrollback when there's nothing to replay.
        let replay = select_attach_replay_bytes(
            false,
            false,
            Vec::new(),
            b"rendered".to_vec(),
            "visible text",
        );
        assert_eq!(replay, b"rendered");
        assert!(!replay.starts_with(ERASE_NATIVE_SCROLLBACK));
        assert!(!replay.starts_with(ATTACH_SCREEN_ENTER_ESCAPE));
    }

    #[test]
    fn attach_replay_falls_back_to_raw_if_normal_plaintext_is_blank() {
        let replay =
            select_attach_replay_bytes(false, true, b"raw".to_vec(), b"rendered".to_vec(), "   ");
        assert_eq!(replay, with_normal_prefix(b"raw"));
        assert!(!replay.starts_with(ATTACH_SCREEN_ENTER_ESCAPE));
    }

    #[test]
    fn attach_replay_falls_back_to_raw_if_alternate_snapshot_is_empty() {
        let replay = select_attach_replay_bytes(true, true, b"raw".to_vec(), Vec::new(), "");
        assert_eq!(replay, with_alt_prefix(b"raw"));
    }

    #[test]
    fn attach_replay_falls_back_to_raw_if_alternate_plaintext_is_blank() {
        let replay =
            select_attach_replay_bytes(true, true, b"raw".to_vec(), b"rendered".to_vec(), "   ");
        assert_eq!(replay, with_alt_prefix(b"raw"));
    }

    #[test]
    fn apply_winsize_is_noop_when_dimensions_are_unchanged() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        proxy.screen.apply_bytes(b"\x1b[?1049h\x1b[2J\x1b[Hhello");

        let before = proxy.screen.render();
        let changed = proxy.apply_winsize(&nix::pty::Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });
        let after = proxy.screen.render();

        assert!(!changed);
        assert_eq!(before, after);
    }

    #[test]
    fn apply_winsize_ignores_zero_dimensions() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let before = proxy.screen.size();
        let changed = proxy.apply_winsize(&nix::pty::Winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        });

        assert!(!changed);
        assert_eq!(before, proxy.screen.size());
    }

    #[test]
    fn detach_clears_partial_detach_sequence_state() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(&[DEFAULT_DETACH_SEQUENCE[0]]);
        assert!(forwarded.is_empty());
        assert_eq!(proxy.pending_detach_match_len, 1);

        let _ = proxy.detach();

        assert_eq!(proxy.pending_detach_match_len, 0);
        assert!(proxy.pending_detach_escape.is_empty());
        let forwarded = proxy.filter_client_input(b"x");
        assert_eq!(forwarded, b"x");
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_forwards_bare_esc_immediately() {
        // Regression test for issue #941: bare ESC must be forwarded right away,
        // not buffered waiting for a possible CSI-u detach sequence.
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b");
        assert_eq!(forwarded, b"\x1b");
        assert!(proxy.pending_detach_escape.is_empty());
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_forwards_esc_not_paired_with_next_key() {
        // ESC followed by a non-'[' byte must both be forwarded as-is, not
        // delayed and reordered into an Alt+key sequence.
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1ba");
        assert_eq!(forwarded, b"\x1ba");
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_on_default_sequence() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(&DEFAULT_DETACH_SEQUENCE);
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_on_custom_sequence() {
        let mut proxy = build_test_proxy(&[0x01, b'x']);
        let forwarded = proxy.filter_client_input(&[0x01, b'x']);
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_forwards_partial_mismatch() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(&[0x1d, b'x']);
        assert_eq!(forwarded, vec![0x1d, b'x']);
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_on_enhanced_csi_u_suffix() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1d\x1b[100;1u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_on_chunked_enhanced_csi_u_suffix() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1d\x1b[10");
        assert!(forwarded.is_empty());
        assert!(!proxy.take_detach_request());

        let forwarded = proxy.filter_client_input(b"0;1u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_forwards_invalid_enhanced_suffix() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1d\x1b[120;1u");
        assert_eq!(forwarded, b"\x1d\x1b[120;1u");
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_when_control_prefix_arrives_as_enhanced_csi_u() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[93;5ud");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_when_both_keys_arrive_as_enhanced_csi_u() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[93;5u\x1b[100;1u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_with_kitty_event_type_reports() {
        // pi pushes kitty flags 7, so Ctrl-] arrives as a press then a release
        // (and repeats when held). These must not reset the partial match.
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[93;5u");
        assert!(forwarded.is_empty());
        let forwarded = proxy.filter_client_input(b"\x1b[93;5:2u\x1b[93;5:3u");
        assert!(forwarded.is_empty());
        assert_eq!(proxy.pending_detach_match_len, 1);
        let forwarded = proxy.filter_client_input(b"d");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_with_explicit_press_alternate_keys_and_locks() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        // Alternate base-layout key, Caps Lock (bit 64) and explicit press.
        let forwarded = proxy.filter_client_input(b"\x1b[93::93;69:1u\x1b[100;1:1u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_does_not_match_detach_on_release_only() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[93;5:3ud");
        assert_eq!(forwarded, b"\x1b[93;5:3ud");
        assert!(!proxy.take_detach_request());
    }

    #[test]
    fn filter_client_input_detaches_when_control_prefix_arrives_as_xterm_modify_other_keys() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[27;5;93~d");
        assert!(forwarded.is_empty());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn read_fd_once_returns_retry_for_nonblocking_would_block() {
        let (reader, _writer) = UnixStream::pair().expect("socket pair");
        assert!(super::set_nonblocking(reader.as_raw_fd()));

        let mut buf = [0u8; 8];
        let result = read_fd_once(reader.as_raw_fd(), &mut buf).expect("read should not fail");
        assert!(matches!(result, ReadFdOutcome::Retry));
    }

    #[test]
    fn write_all_fd_retries_after_would_block() {
        let (reader, mut writer) = UnixStream::pair().expect("socket pair");
        assert!(super::set_nonblocking(writer.as_raw_fd()));
        let (result_tx, result_rx) = std::sync::mpsc::channel();

        let fill_buf = vec![b'x'; 8192];
        loop {
            match writer.write(&fill_buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => panic!("failed to fill socket buffer: {err}"),
            }
        }

        let reader_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            let mut reader = reader;
            reader
                .set_read_timeout(Some(Duration::from_millis(100)))
                .expect("set read timeout");
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut buf = [0u8; 16 * 1024];
            let mut saw_ok = false;

            while std::time::Instant::now() < deadline {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf[..n].windows(2).any(|window| window == b"ok") {
                            saw_ok = true;
                            break;
                        }
                    }
                    Err(err)
                        if err.kind() == std::io::ErrorKind::WouldBlock
                            || err.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(err) => {
                        let _ = result_tx.send(Err(format!("reader failed: {err}")));
                        return;
                    }
                }
            }

            let _ = result_tx.send(if saw_ok {
                Ok(())
            } else {
                Err("reader never observed retried write".to_string())
            });
        });

        write_all_fd(writer.as_raw_fd(), b"ok").expect("write_all_fd should retry");
        match result_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("{err}"),
            Err(err) => panic!("reader thread timed out: {err}"),
        }
        reader_thread.join().expect("reader thread");
    }

    #[test]
    fn proxy_client_to_master_detaches_terminal_on_eof() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let (reader, writer) = UnixStream::pair().expect("socket pair");
        proxy.client = Some(AttachedClient::terminal(
            reader.as_raw_fd(),
            libc::STDOUT_FILENO,
        ));

        drop(writer);

        assert!(proxy.proxy_client_to_master());
        assert!(proxy.client.is_none());
    }

    #[test]
    fn proxy_master_to_client_detaches_terminal_on_write_error() {
        let (master_reader, mut master_writer) = UnixStream::pair().expect("socket pair");
        let master = unsafe { OwnedFd::from_raw_fd(master_reader.into_raw_fd()) };
        let mut proxy = build_test_proxy_with_master(master, &DEFAULT_DETACH_SEQUENCE);
        proxy.client = Some(AttachedClient::terminal(libc::STDIN_FILENO, -1));

        master_writer.write_all(b"hello").expect("write PTY output");

        assert!(proxy.proxy_master_to_client());
        assert!(proxy.client.is_none());
    }

    #[test]
    fn resume_terminal_after_prompt_is_noop_without_terminal_client() {
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);

        assert!(!proxy.resume_terminal_after_prompt());
        assert!(proxy.saved_termios.is_none());
    }

    #[test]
    fn filter_client_input_raw_ctrl_c_from_terminal_sets_interrupt_and_forwards() {
        let (mut proxy, _slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = filter_and_deliver(&mut proxy, b"\x03");
        assert_eq!(
            forwarded, b"\x03",
            "the byte must still reach the pty, whose line discipline raises SIGINT \
             on the foreground job"
        );
        assert!(proxy.take_interrupt_request().is_some());
    }

    #[test]
    fn filter_client_input_records_the_signalled_pgroup_with_the_interrupt() {
        let (mut proxy, _slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        // Off the master: the slave is not this process's controlling terminal,
        // so tcgetpgrp on it fails with ENOTTY.
        let foreground = tcgetpgrp(&proxy.master).expect("tcgetpgrp");

        filter_and_deliver(&mut proxy, b"\x03");

        assert_eq!(
            proxy.take_interrupt_request(),
            Some(foreground),
            "the relay must target the job the line discipline signalled, not whichever \
             job holds the terminal by the time the supervisor gets round to relaying"
        );
    }

    #[test]
    fn filter_client_input_ctrl_c_from_socket_client_sets_interrupt() {
        let (mut proxy, _slave) = build_test_proxy_over_pty(&DEFAULT_DETACH_SEQUENCE);
        attach_socket_client(&mut proxy);
        let forwarded = filter_and_deliver(&mut proxy, b"\x03");
        assert_eq!(forwarded, b"\x03");
        assert!(
            proxy.take_interrupt_request().is_some(),
            "a reattached client's interrupt reaches the same line discipline the local \
             terminal's does, so it kills the foreground job and must be relayed too"
        );
    }

    #[test]
    fn filter_client_input_raw_ctrl_backslash_from_terminal_sets_quit_and_forwards() {
        let (mut proxy, _slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = filter_and_deliver(&mut proxy, b"\x1c");
        assert_eq!(
            forwarded, b"\x1c",
            "the byte must still reach the pty, whose line discipline raises SIGQUIT \
             on the foreground job"
        );
        assert!(proxy.take_quit_request().is_some());
    }

    #[test]
    fn filter_client_input_requests_nothing_while_the_pty_has_isig_off() {
        let (mut proxy, slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        edit_slave_termios(&slave, |attrs| attrs.local_flags.remove(LocalFlags::ISIG));

        let forwarded = filter_and_deliver(&mut proxy, b"\x03\x1c");

        assert_eq!(forwarded, b"\x03\x1c");
        assert!(
            proxy.take_interrupt_request().is_none() && proxy.take_quit_request().is_none(),
            "with ISIG off the line discipline raises nothing for either byte, so a relay \
             would signal mediated children the kernel signalled nothing for"
        );
    }

    fn filter_and_deliver(proxy: &mut PtyProxy, bytes: &[u8]) -> Vec<u8> {
        let filtered = proxy.filter_client_input(bytes);
        proxy.input = zeroize::Zeroizing::new(filtered.clone());
        assert!(proxy.write_input());
        filtered
    }

    #[test]
    fn filter_client_input_follows_a_remapped_interrupt_char() {
        let (mut proxy, slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        edit_slave_termios(&slave, |attrs| {
            attrs.control_chars[SpecialCharacterIndices::VINTR as usize] = 0x07;
        });

        assert!(
            !filter_and_deliver(&mut proxy, b"\x03").is_empty()
                && proxy.take_interrupt_request().is_none(),
            "0x03 is ordinary input once VINTR points elsewhere"
        );
        filter_and_deliver(&mut proxy, b"\x07");
        assert!(
            proxy.take_interrupt_request().is_some(),
            "the byte the line discipline actually raises SIGINT for must be the one relayed"
        );
    }

    #[test]
    fn filter_client_input_requests_no_interrupt_when_the_intr_char_is_disabled() {
        let (mut proxy, slave) = build_test_proxy_over_pty_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        edit_slave_termios(&slave, |attrs| {
            attrs.control_chars[SpecialCharacterIndices::VINTR as usize] = libc::_POSIX_VDISABLE;
        });

        filter_and_deliver(&mut proxy, &[0x03, libc::_POSIX_VDISABLE]);

        assert!(
            proxy.take_interrupt_request().is_none(),
            "a disabled VINTR raises no SIGINT, and its sentinel value is not itself a key"
        );
    }

    #[test]
    fn filter_client_input_ctrl_c_consumed_by_the_detach_sequence_requests_no_interrupt() {
        let (mut proxy, _slave) = build_test_proxy_over_pty_with_terminal(b"\x03");
        let forwarded = filter_and_deliver(&mut proxy, b"\x03");
        assert!(forwarded.is_empty(), "the detach match swallows the byte");
        assert!(proxy.take_detach_request());
        assert!(
            proxy.take_interrupt_request().is_none(),
            "a byte the pty never sees raises no SIGINT there, so it must relay none"
        );
    }

    // --- Ctrl-Z suspension detection ---

    #[test]
    fn filter_client_input_raw_ctrl_z_from_terminal_sets_suspension() {
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1a");
        assert!(forwarded.is_empty());
        assert!(proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_csi_u_ctrl_z_lowercase_z_sets_suspension() {
        // Kitty keyboard protocol: Ctrl-Z as \x1b[122;5u (codepoint 122 = 'z').
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[122;5u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_csi_u_ctrl_z_uppercase_z_sets_suspension() {
        // Alternative encoding: \x1b[90;5u (codepoint 90 = 'Z').
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[90;5u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_csi_u_ctrl_z_chunked_across_reads_sets_suspension() {
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[12");
        assert!(forwarded.is_empty());
        assert!(!proxy.take_suspension_request());

        let forwarded = proxy.filter_client_input(b"2;5u");
        assert!(forwarded.is_empty());
        assert!(proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_unrelated_csi_u_does_not_set_suspension() {
        // \x1b[97;5u = Ctrl-A (codepoint 97 = 'a'); must not suspend and must
        // be forwarded unchanged.
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[97;5u");
        assert_eq!(forwarded, b"\x1b[97;5u");
        assert!(!proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_raw_ctrl_z_from_non_terminal_is_forwarded() {
        // Socket (non-terminal) clients do not suspend; raw 0x1A is data.
        let mut proxy = build_test_proxy(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1a");
        assert_eq!(forwarded, b"\x1a");
        assert!(!proxy.take_suspension_request());
    }

    #[test]
    fn filter_client_input_csi_u_detach_still_works_with_terminal_client() {
        // Regression: a CSI-u detach key must still match for terminal clients.
        // Default detach is [0x1d, 'd']; 0x1d = Ctrl-] encodes as \x1b[93;5u.
        let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
        let forwarded = proxy.filter_client_input(b"\x1b[93;5ud");
        assert!(forwarded.is_empty());
        assert!(!proxy.take_suspension_request());
        assert!(proxy.take_detach_request());
    }

    #[test]
    fn attach_socket_binds_and_connects_over_sun_path_limit() {
        use std::time::{SystemTime, UNIX_EPOCH};

        // Usable `sockaddr_un.sun_path` bytes (sizeof - 1, for the NUL):
        // macOS caps sun_path at 104, Linux/most others at 108.
        let sun_path_max: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the system clock is set after the UNIX epoch")
            .as_nanos();
        let pid = std::process::id();

        // A deep sessions directory whose "<dir>/<id>.sock" overflows sun_path
        let root = std::env::temp_dir().join(format!("nono-sunpath-deep-{pid}-{nanos}"));
        let mut deep = root.clone();
        while deep.join("0123456789abcdef.sock").as_os_str().len() <= sun_path_max {
            deep = deep.join("deeeeeeeeeeeeeeeeep");
        }
        std::fs::create_dir_all(&deep).expect("a unique deep dir tree under TMPDIR is creatable");
        let canonical = deep.join("0123456789abcdef.sock");
        assert!(
            canonical.as_os_str().len() > sun_path_max,
            "test setup: canonical socket path must exceed the sun_path limit"
        );

        assert!(
            UnixListener::bind(&canonical).is_err(),
            "precondition: over-long path must reject a direct bind"
        );

        // Address the socket through a short directory symlink pointing
        // at the deep directory.
        let link =
            std::path::PathBuf::from("/tmp").join(format!("nono-sunpath-link-{pid}-{nanos}"));
        std::os::unix::fs::symlink(&deep, &link).expect("short dir symlink is creatable");
        let bind_path = link.join("0123456789abcdef.sock");
        assert!(
            bind_path.as_os_str().len() <= sun_path_max,
            "the symlinked bind path must stay within sun_path"
        );

        // Binding through the short symlink succeeds and the socket inode lands at
        // its canonical location.
        let listener = UnixListener::bind(&bind_path)
            .expect("binding through the short symlink keeps the address within sun_path");
        assert!(
            canonical.exists(),
            "socket must exist at the canonical deep path, so stat/chmod/cleanup still work there"
        );

        // The client side (`nono attach`) connects through the same short path and
        // reaches the listener.
        assert!(
            UnixStream::connect(&canonical).is_err(),
            "precondition: over-long path must reject a direct connect"
        );
        let _client =
            UnixStream::connect(&bind_path).expect("the short-path connect reaches the listener");
        listener
            .accept()
            .expect("a client connection is pending, so accept returns it");

        drop(listener);
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&root);
    }
}
