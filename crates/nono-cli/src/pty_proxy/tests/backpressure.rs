use super::*;
use std::os::fd::AsFd;

const TIMEOUT: Duration = Duration::from_secs(10);

// A blocked syscall cannot check its own deadline. Dropping the sender on
// return or panic disarms the watchdog. This never signals another process.
fn deadline() -> std::sync::mpsc::Sender<()> {
    let (stop, done) = std::sync::mpsc::channel();
    thread::spawn(move || {
        if done.recv_timeout(TIMEOUT) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            eprintln!("relay did not return within {TIMEOUT:?}");
            std::process::abort();
        }
    });
    stop
}

/// Fill the live send queue, recording the effective platform-specific capacity.
fn fill_socket(mut socket: &UnixStream) -> usize {
    socket.set_nonblocking(true).expect("nonblocking");
    let mut filled = 0;
    loop {
        match socket.write(&[b'p'; 4096]) {
            Ok(n) => {
                assert!(n > 0);
                filled += n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return filled,
            Err(e) => panic!("prefill: {e}"),
        }
        assert!(filled < 4 * 1024 * 1024);
    }
}

#[test]
fn relay_master_is_nonblocking_but_child_stdio_is_blocking() {
    let pair = super::super::open_pty().expect("create production PTY");
    let flags = |fd: &OwnedFd| super::super::get_fd_flags(fd.as_raw_fd()).expect("flags");
    assert_eq!(flags(&pair.slave) & libc::O_NONBLOCK, 0);
    assert_ne!(flags(&pair.master) & libc::O_NONBLOCK, 0);
}

#[test]
fn failed_socket_output_preserves_unread_client_input() {
    let _deadline = deadline();
    let (master, mut child) = UnixStream::pair().expect("simulated PTY");
    let mut proxy = build_test_proxy_with_master(master.into(), &DEFAULT_DETACH_SEQUENCE);
    let (client, mut writer) = UnixStream::pair().expect("client");
    proxy.client = Some(AttachedClient::socket(client.into()));
    let input = vec![b'x'; 6000];
    writer
        .write_all(&input)
        .expect("queue more than one input read");
    drop(writer);
    child
        .write_all(b"!")
        .expect("child output to closed socket");
    assert!(proxy.proxy_master_to_client());
    assert!(
        proxy.client.is_some(),
        "closing output discarded queued input"
    );
    while proxy.client.is_some() {
        assert!(proxy.proxy_client_to_master());
    }
    let mut received = vec![0; input.len()];
    child
        .read_exact(&mut received)
        .expect("child receives all input");
    assert_eq!(received, input);
}

#[test]
fn released_terminal_action_does_not_suspend_a_detached_session() {
    let mut proxy = build_test_proxy_with_terminal(&DEFAULT_DETACH_SEQUENCE);
    proxy.filter_client_input(b"\x1a");
    // The poll handler can release input and process detach in the same turn.
    proxy.client = None;
    assert!(!proxy.take_suspension_request());
}

struct Relay {
    proxy: PtyProxy,
    child: std::fs::File,
    peer: UnixStream,
    sent: Vec<u8>,
}

impl Relay {
    /// Use the production PTY constructor and saturate the kernel's actual queue.
    fn paused() -> Self {
        let pair = super::super::open_pty().expect("production PTY");
        edit_slave_termios(&pair.slave, nix::sys::termios::cfmakeraw);
        assert!(super::super::set_nonblocking(pair.slave.as_raw_fd()));
        let mut proxy = build_test_proxy_with_master(pair.master, &DEFAULT_DETACH_SEQUENCE);
        proxy.session_id = "/invalid-test-id".into();
        let (client, peer) = UnixStream::pair().expect("attachment");
        client.set_nonblocking(true).expect("nonblocking source");
        proxy.client = Some(AttachedClient::socket(client.into()));
        let mut relay = Self {
            proxy,
            child: pair.slave.into(),
            peer,
            sent: Vec::new(),
        };
        while PtyProxy::poll_fds(Some(&relay.proxy))[1].fd >= 0 {
            // Use every byte value, including NUL and invalid UTF-8, in an order
            // that won't trigger Ctrl-] d or ESC [. Give each batch its own
            // offset so swapping two otherwise identical batches fails the test.
            let mut batch: [u8; 1024] = std::array::from_fn(|i| i as u8);
            batch[..size_of::<usize>()].copy_from_slice(&relay.sent.len().to_le_bytes());
            relay.peer.write_all(&batch).expect("input");
            relay.sent.extend_from_slice(&batch);
            assert!(relay.sent.len() < 4 * 1024 * 1024);
            relay.tick(1000);
        }
        relay
    }

    fn tick(&mut self, wait_ms: i32) -> i32 {
        let mut fds = PtyProxy::poll_fds(Some(&self.proxy));
        // SAFETY: the array owns four initialized poll descriptors.
        let n = unsafe { libc::poll(fds.as_mut_ptr(), 4, wait_ms) };
        assert!(n >= 0);
        assert!(crate::exec_strategy::handle_pty_poll_events(
            &mut self.proxy,
            fds.map(|fd| fd.revents),
            "test",
        ));
        n
    }

    fn recover(&mut self) {
        let mut received = Vec::new();
        let mut buf = [0; 4096];
        while received.len() < self.sent.len() {
            match self.child.read(&mut buf) {
                Ok(n) => {
                    assert!(n > 0);
                    received.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("child input: {e}"),
            }
            self.tick(1);
        }
        assert_eq!(received, self.sent);
        assert_eq!(
            PtyProxy::poll_fds(Some(&self.proxy))[0].events,
            libc::POLLIN
        );
    }
}

#[test]
fn stale_client_readiness_preserves_pending_input() {
    let _deadline = deadline();
    let mut relay = Relay::paused();
    let tail = vec![b'z'; 6000];
    relay.peer.write_all(&tail).expect("queue more input");
    relay.sent.extend_from_slice(&tail);

    // An approval wait can leave input pending after the outer loop has
    // already polled the client. Dispatch that earlier readiness notification.
    assert!(crate::exec_strategy::handle_pty_poll_events(
        &mut relay.proxy,
        [0, libc::POLLIN, 0, 0],
        "stale client readiness",
    ));
    relay.recover();
}

#[test]
fn full_child_queue_keeps_servicing_output_and_recovers_through_poll() {
    let _deadline = deadline();
    let mut relay = Relay::paused();
    let marker = b"\0\xff!";
    relay.child.write_all(marker).expect("child output");
    relay.tick(1000);
    let mut output = [0; 3];
    relay
        .peer
        .read_exact(&mut output)
        .expect("output during pressure");
    assert_eq!(&output, marker);
    // Leave a readable and hung-up source behind the accepted batch.
    let last = vec![b'z'; 6000];
    relay.peer.write_all(&last).expect("multi-batch tail");
    relay.sent.extend_from_slice(&last);
    relay.peer.shutdown(std::net::Shutdown::Both).expect("EOF");
    relay
        .child
        .write_all(b"!")
        .expect("output races the closed peer");
    relay.tick(1000);
    // Linux may move bytes into the line discipline asynchronously. Settle the
    // master before asserting that a hung-up client cannot wake a paused poll.
    while relay.tick(10) != 0 {
        if relay.proxy.client.is_none() {
            break;
        }
    }
    relay.recover();
    while relay.proxy.client.is_some() {
        relay.tick(100);
    }
    assert_eq!(
        relay
            .child
            .read(&mut [0])
            .expect_err("trailing input")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn approval_view_keeps_pending_application_input_and_consumes_its_own_reply() {
    let _deadline = deadline();
    let mut relay = Relay::paused();
    relay.proxy.update_approval_view(
        &approval_pending(),
        std::time::Instant::now() + Duration::from_secs(1),
    );
    assert!(relay.proxy.approval_view.frame.is_some());
    relay
        .peer
        .write_all(b"yes\r")
        .expect("reply to approval view");
    // Opening the view must not discard the paste already promised to the child.
    relay.recover();
    relay.tick(10);
    assert_eq!(
        relay
            .child
            .read(&mut [0])
            .expect_err("view reply reached child")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn takeover_preserves_input_order_and_rejects_a_live_or_unread_peer() {
    let _deadline = deadline();
    for unread in [false, true] {
        let mut relay = Relay::paused();
        // Keep the pathname live for real attach handshakes.
        let dir = tempfile::tempdir_in("/tmp").expect("short private directory");
        relay.proxy.attach_path = dir.path().join("attach.sock");
        relay.proxy.attach_listener =
            UnixListener::bind(&relay.proxy.attach_path).expect("listener");
        let connect = |proxy: &mut PtyProxy, expected| {
            let mut peer = UnixStream::connect(&proxy.attach_path).expect("attach request");
            peer.write_all(&encode_attach_request_frame(None))
                .expect("handshake");
            assert_eq!(proxy.try_accept(), expected);
            let mut ack = [0];
            peer.read_exact(&mut ack).expect("attach acknowledgement");
            assert_eq!(
                ack[0],
                if expected {
                    super::super::ATTACH_ACK_OK
                } else {
                    super::super::ATTACH_ACK_BUSY
                }
            );
            peer
        };
        connect(&mut relay.proxy, false);
        if unread {
            relay.peer.write_all(b"old-tail").expect("old input");
            relay.sent.extend_from_slice(b"old-tail");
        }
        relay
            .peer
            .shutdown(std::net::Shutdown::Write)
            .expect("old EOF");
        let mut replacement = connect(&mut relay.proxy, !unread);
        if unread {
            relay.recover();
            while relay.proxy.client.is_some() {
                relay.tick(100);
            }
        } else {
            replacement.write_all(b"new").expect("replacement input");
            relay.sent.extend_from_slice(b"new");
            relay.recover();
        }
    }
}

#[test]
fn attachment_actions_wait_for_delivery_and_are_cancelled_by_independent_detach() {
    let _deadline = deadline();
    for detach in ["never", "before writing", "after writing"] {
        let (master, mut child) = UnixStream::pair().expect("master");
        let filled = fill_socket(&master);
        let mut proxy = build_test_proxy_with_master(master.into(), &DEFAULT_DETACH_SEQUENCE);
        proxy.session_id = "/invalid-test-id".into();
        let (client, mut peer) = UnixStream::pair().expect("terminal stand-in");
        peer.write_all(b"old\x1a\x1dd")
            .expect("keys in the same input read");
        // Give the parser local-terminal semantics for this read only. Return
        // the socket before assertions so Drop cannot reset the runner's tty.
        let fd = client.as_raw_fd();
        proxy.client = Some(AttachedClient::terminal(fd, fd));
        let accepted = proxy.proxy_client_to_master();
        let suspended = proxy.take_suspension_request();
        proxy.client = Some(AttachedClient::socket(client.into()));
        assert!(accepted && !suspended && !proxy.take_detach_request());

        if detach == "before writing" {
            proxy.detach();
        }
        child
            .read_exact(&mut vec![0; filled])
            .expect("release input pressure");
        assert!(proxy.write_input());
        if detach == "after writing" {
            proxy.detach();
        }
        let mut actual = [0; 3];
        child
            .read_exact(&mut actual)
            .expect("accepted input survives detach");
        assert_eq!(&actual, b"old");
        // An independent detach cancels the old client's shortcuts. Otherwise
        // opening a new terminal could suspend or detach it immediately.
        let socket = proxy.client.take();
        proxy.client = Some(AttachedClient::terminal(peer.as_raw_fd(), peer.as_raw_fd()));
        let suspended = proxy.take_suspension_request();
        proxy.client = socket;
        assert_eq!(suspended, detach == "never");
        assert_eq!(proxy.take_detach_request(), detach == "never");
    }
}

#[test]
fn signal_mediation_follows_accepted_prefix_and_termios_at_each_write() {
    let _deadline = deadline();
    for (before, after) in [(true, true), (true, false), (false, true)] {
        let pair = super::super::open_pty().expect("production PTY");
        edit_slave_termios(&pair.slave, |attrs| {
            nix::sys::termios::cfmakeraw(attrs);
            attrs
                .local_flags
                .insert(LocalFlags::ISIG | LocalFlags::NOFLSH);
            attrs.local_flags.set(LocalFlags::ISIG, before);
            attrs.control_chars[SpecialCharacterIndices::VINTR as usize] = b'!';
            attrs.control_chars[SpecialCharacterIndices::VQUIT as usize] = b'?';
        });
        let mut proxy = build_test_proxy_with_master(pair.master, &DEFAULT_DETACH_SEQUENCE);
        let group = tcgetpgrp(&proxy.master).expect("foreground group");
        let mut batch = vec![b'a'; 128 * 1024];
        batch[0] = b'!';
        *batch.last_mut().expect("suffix") = b'?';
        proxy.input = zeroize::Zeroizing::new(batch);
        assert!(proxy.write_input());
        assert!(proxy.written > 0 && proxy.written < proxy.input.len());
        assert_eq!(proxy.take_interrupt_request(), before.then_some(group));
        assert_eq!(proxy.take_quit_request(), None);
        // Change which signal '?' generates while that byte is still pending.
        edit_slave_termios(&pair.slave, |attrs| {
            attrs.local_flags.set(LocalFlags::ISIG, after);
            attrs.control_chars[SpecialCharacterIndices::VINTR as usize] = b'?';
            attrs.control_chars[SpecialCharacterIndices::VQUIT as usize] = libc::_POSIX_VDISABLE;
        });
        assert!(super::super::set_nonblocking(pair.slave.as_raw_fd()));
        while !proxy.input.is_empty() {
            read_fd_once(pair.slave.as_raw_fd(), &mut [0; 4096]).expect("make room");
            assert!(proxy.write_input());
        }
        assert_eq!(proxy.take_interrupt_request(), after.then_some(group));
        assert_eq!(proxy.take_quit_request(), None);
    }
}

#[test]
fn relay_io_failures_are_reported() {
    let (socket, _peer) = UnixStream::pair().expect("socketpair");
    let readonly = std::fs::File::open("/dev/null").expect("read-only fd");
    let mut proxy = build_test_proxy_with_master(readonly.into(), &DEFAULT_DETACH_SEQUENCE);
    proxy.input = zeroize::Zeroizing::new(vec![b'x']);
    assert!(
        !crate::exec_strategy::handle_pty_poll_events(&mut proxy, [libc::POLLOUT, 0, 0, 0], "test"),
        "unusable master stops the relay"
    );
    assert_eq!(
        super::super::try_write(socket.as_fd(), &[])
            .expect_err("no progress")
            .kind(),
        std::io::ErrorKind::WriteZero
    );
}
