use super::*;
use nono::supervisor::socket::send_fd_via_socket;

#[test]
fn test_recv_stdio_fds_sets_cloexec() {
    let (a, b) = UnixStream::pair().expect("socketpair");
    let mut pipes = Vec::new();
    for _ in 0..3 {
        let (r, w) = nix::unistd::pipe().expect("pipe");
        send_fd_via_socket(a.as_raw_fd(), r.as_raw_fd()).expect("send");
        pipes.push((r, w));
    }
    let fds = recv_stdio_fds(&b).expect("recv");
    for fd in [&fds.stdin, &fds.stdout, &fds.stderr] {
        // SAFETY: fd is a valid open descriptor.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }
}
