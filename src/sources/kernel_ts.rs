//! Kernel-side packet timestamping helpers (Linux).
//!
//! Reads the kernel's per-packet software receive timestamp via
//! `SO_TIMESTAMPNS` + `SCM_TIMESTAMPNS` ancillary data, and the socket's
//! cumulative overflow-drop counter via `SO_RXQ_OVFL`. These helpers return
//! the *raw* `CLOCK_REALTIME` stamp (or `None` when the cmsg is missing);
//! conversion to the common timeline and the accounting of missing stamps is
//! done by the caller through [`crate::clock::ClockSync`] — there is no silent
//! fallback in here.
//!
//! `SO_TIMESTAMPNS` is a kernel *software* stamp taken in the receive path
//! (`netif_receive_skb` / socket enqueue), 1 ns resolution; its accuracy is
//! bounded by where in the stack it is taken, not by its resolution. It is not
//! a NIC hardware timestamp (that needs `SO_TIMESTAMPING` with
//! `SOF_TIMESTAMPING_RX_HARDWARE` and NIC support).

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::mem::MaybeUninit;
    use std::os::unix::io::RawFd;

    /// `SO_RXQ_OVFL` (asm-generic/socket.h). Same value on x86_64 and aarch64.
    pub const SO_RXQ_OVFL: libc::c_int = 40;

    /// Per-message ancillary buffer; fits SCM_TIMESTAMPNS (32 B) + SO_RXQ_OVFL (20 B).
    const CMSG_BUF_SIZE: usize = 128;

    fn setsockopt_int(fd: RawFd, level: libc::c_int, name: libc::c_int, val: libc::c_int) -> io::Result<()> {
        let r = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Enable nanosecond software receive timestamps on `fd`.
    pub fn enable_kernel_timestamps(fd: RawFd) -> io::Result<()> {
        setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1)
    }

    /// Ask the kernel to attach the socket's cumulative drop counter to every
    /// received message (UDP sockets).
    pub fn enable_rxq_ovfl(fd: RawFd) -> io::Result<()> {
        setsockopt_int(fd, libc::SOL_SOCKET, SO_RXQ_OVFL, 1)
    }

    /// Effective SO_RCVBUF (the kernel doubles the requested value and caps
    /// it at net.core.rmem_max).
    pub fn recv_buffer_size(fd: RawFd) -> Option<usize> {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let r = unsafe {
            libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &mut v as *mut _ as *mut libc::c_void, &mut len)
        };
        if r < 0 { None } else { Some(v as usize) }
    }

    /// Walk the cmsgs of `hdr`, returning (realtime stamp ns, cumulative drops).
    unsafe fn parse_cmsgs(hdr: &libc::msghdr) -> (Option<i64>, Option<u32>) {
        let mut ts = None;
        let mut ovfl = None;
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            let h = &*cmsg;
            if h.cmsg_level == libc::SOL_SOCKET {
                if h.cmsg_type == libc::SCM_TIMESTAMPNS {
                    let t = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::timespec);
                    ts = Some(t.tv_sec as i64 * 1_000_000_000 + t.tv_nsec as i64);
                } else if h.cmsg_type == SO_RXQ_OVFL {
                    ovfl = Some(std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const u32));
                }
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
        (ts, ovfl)
    }

    /// Receive one datagram. Returns (bytes, kernel realtime stamp if present).
    pub fn recv_with_timestamp(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<i64>)> {
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
        let mut cmsg_buf: [MaybeUninit<u8>; CMSG_BUF_SIZE] = unsafe { MaybeUninit::uninit().assume_init() };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = cmsg_buf.len();
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let (ts, _) = unsafe { parse_cmsgs(&msg) };
        Ok((n as usize, ts))
    }

    /// Pre-allocated state for `recvmmsg`-based batched reception.
    pub struct BatchRecv {
        bufs: Vec<Vec<u8>>,
        #[allow(dead_code)]
        iovecs: Vec<libc::iovec>,
        cmsg_bufs: Vec<[u8; CMSG_BUF_SIZE]>,
        msgs: Vec<libc::mmsghdr>,
    }

    impl BatchRecv {
        pub fn new(batch_size: usize, buf_size: usize) -> Self {
            assert!(batch_size > 0);
            let mut bufs: Vec<Vec<u8>> = (0..batch_size).map(|_| vec![0u8; buf_size]).collect();
            let mut cmsg_bufs: Vec<[u8; CMSG_BUF_SIZE]> = (0..batch_size).map(|_| [0u8; CMSG_BUF_SIZE]).collect();
            let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(batch_size);
            let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(batch_size);
            for b in bufs.iter_mut() {
                iovecs.push(libc::iovec { iov_base: b.as_mut_ptr() as *mut libc::c_void, iov_len: buf_size });
            }
            for i in 0..batch_size {
                let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
                hdr.msg_iov = &mut iovecs[i];
                hdr.msg_iovlen = 1;
                hdr.msg_control = cmsg_bufs[i].as_mut_ptr() as *mut libc::c_void;
                hdr.msg_controllen = CMSG_BUF_SIZE;
                msgs.push(libc::mmsghdr { msg_hdr: hdr, msg_len: 0 });
            }
            BatchRecv { bufs, iovecs, cmsg_bufs, msgs }
        }

        /// Receive up to `capacity` messages (blocks for the first one until
        /// SO_RCVTIMEO). `Ok(0)` on timeout so the caller can poll cancellation.
        pub fn recvmmsg(&mut self, fd: RawFd) -> io::Result<usize> {
            for (i, hdr) in self.msgs.iter_mut().enumerate() {
                hdr.msg_hdr.msg_controllen = CMSG_BUF_SIZE;
                hdr.msg_hdr.msg_control = self.cmsg_bufs[i].as_mut_ptr() as *mut libc::c_void;
                hdr.msg_len = 0;
            }
            let n = unsafe {
                libc::recvmmsg(fd, self.msgs.as_mut_ptr(), self.msgs.len() as libc::c_uint, libc::MSG_WAITFORONE, std::ptr::null_mut())
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut {
                    return Ok(0);
                }
                return Err(err);
            }
            Ok(n as usize)
        }

        pub fn frame(&self, i: usize) -> &[u8] {
            &self.bufs[i][..self.msgs[i].msg_len as usize]
        }

        /// (kernel realtime stamp, cumulative socket drops) for frame `i`.
        pub fn meta(&self, i: usize) -> (Option<i64>, Option<u32>) {
            unsafe { parse_cmsgs(&self.msgs[i].msg_hdr) }
        }
    }

    /// CPU usage of the calling thread.
    pub fn thread_usage() -> Option<crate::registry::ThreadUsage> {
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) };
        if r != 0 {
            return None;
        }
        Some(crate::registry::ThreadUsage {
            user_us: ru.ru_utime.tv_sec as u64 * 1_000_000 + ru.ru_utime.tv_usec as u64,
            sys_us: ru.ru_stime.tv_sec as u64 * 1_000_000 + ru.ru_stime.tv_usec as u64,
            voluntary_ctx_switches: ru.ru_nvcsw as u64,
            involuntary_ctx_switches: ru.ru_nivcsw as u64,
        })
    }
}

/// CPU usage of the calling thread (not available off Linux).
#[cfg(not(target_os = "linux"))]
pub fn thread_usage() -> Option<crate::registry::ThreadUsage> {
    None
}
