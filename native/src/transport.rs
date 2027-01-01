//! Protocol-independent, deadline-bounded UDP transport.
use pyo3::{
    PyErr, PyResult,
    exceptions::{PyOSError, PyValueError},
};
use std::cell::Cell;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

/// How long the datagrams of one frame may take to go out.
pub const FRAME_TIMEOUT: Duration = Duration::from_millis(200);

pub struct Datagram<'a> {
    pub bytes: &'a [u8],
    pub destination: SocketAddrV4,
}
pub trait DatagramTransport: Send {
    /// Errors accept zero; a failure after progress returns the accepted prefix,
    /// except an unreachable receiver, which this batch or the next reports.
    fn send_batch(&mut self, packets: &[Datagram<'_>], deadline: Instant) -> io::Result<usize>;
    /// Hand every datagram the receiver has sent to `each`, without waiting.
    /// An error is the OS's report that the receiver is gone.
    fn receive(&mut self, _each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        Ok(())
    }
    fn close(&mut self);
}

/// Backend, batch size, submissions to the OS, and waits until it took more.
pub type TransportInfo = (&'static str, usize, u64, u64);

/// What an engine sends with. Only tests choose: users get a batched socket.
pub enum Transport {
    Socket(SocketTransport),
    Memory(MemoryTransport),
}
impl Transport {
    /// The mode is "socket", or for tests "capture", which keeps the datagrams, or
    /// "discard". The backend is "batched", "segmented", which doesn't spare a receiver on
    /// this computer, or "portable" for one datagram at a time, as macOS sends.
    pub fn open(
        destinations: Destinations,
        broadcast: bool,
        mode: &str,
        backend: &str,
        batch_size: usize,
    ) -> PyResult<Self> {
        if !["portable", "batched", "segmented"].contains(&backend)
            || !(1..=1024).contains(&batch_size)
        {
            return Err(PyValueError::new_err("invalid transport settings"));
        }
        match mode {
            "socket" => {
                let socket = SocketTransport::new(destinations, backend != "portable", batch_size)
                    .map_err(os_error)?;
                #[cfg(any(target_os = "linux", windows))]
                if let Some(receiver) = socket.receiver.as_ref().filter(|_| backend == "segmented")
                {
                    receiver.spares_this_computer.set(false);
                }
                if broadcast {
                    socket.set_broadcast(true).map_err(os_error)?;
                }
                Ok(Self::Socket(socket))
            }
            "capture" | "discard" => Ok(Self::Memory(MemoryTransport {
                capture: mode == "capture",
                packets: Vec::new(),
            })),
            _ => Err(PyValueError::new_err("invalid transport mode")),
        }
    }

    pub fn info(&self) -> TransportInfo {
        match self {
            Self::Socket(socket) => (
                if socket.batched && cfg!(target_os = "linux") {
                    "batched"
                } else {
                    "portable"
                },
                socket.batch_size,
                socket.syscalls.get(),
                socket.readiness_waits.get(),
            ),
            Self::Memory(memory) => {
                let mode = if memory.capture { "capture" } else { "discard" };
                (mode, 0, 0, 0)
            }
        }
    }

    /// The datagrams that "capture" kept, each with where it went.
    pub fn captures(&self) -> Vec<(Vec<u8>, String)> {
        match self {
            Self::Socket(_) => Vec::new(),
            Self::Memory(memory) => memory.packets.clone(),
        }
    }

    /// For tests of the socket's own settings.
    pub fn socket(&self) -> PyResult<&SocketTransport> {
        match self {
            Self::Socket(socket) => Ok(socket),
            Self::Memory(_) => Err(PyValueError::new_err("requires socket transport")),
        }
    }
}
impl DatagramTransport for Transport {
    fn send_batch(&mut self, packets: &[Datagram<'_>], deadline: Instant) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.send_batch(packets, deadline),
            Self::Memory(memory) => memory.send_batch(packets, deadline),
        }
    }
    fn receive(&mut self, each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        match self {
            Self::Socket(socket) => socket.receive(each),
            Self::Memory(memory) => memory.receive(each),
        }
    }
    fn close(&mut self) {
        match self {
            Self::Socket(socket) => socket.close(),
            Self::Memory(memory) => memory.close(),
        }
    }
}

/// Where a socket transport's datagrams go, which decides the sockets it opens.
pub enum Destinations {
    /// Multicast groups or a broadcast: one unconnected socket. No one receiver
    /// answers, so there is nothing to report.
    Groups,
    /// One unicast receiver: a socket connected to it, so the OS reports a
    /// receiver that is gone (ECONNREFUSED, EHOSTUNREACH) on a later send.
    Receiver(SocketAddrV4),
    /// One unicast receiver, and multicast groups besides: E1.31 unicast sends
    /// its universes and sync to the receiver, and only discovery to its group.
    ReceiverAndGroups(SocketAddrV4),
}

/// The most datagrams in one send with segmentation. Linux before 6.9 takes no more.
#[cfg(any(target_os = "linux", windows))]
const MAX_SEGMENTS: usize = 64;
/// The most bytes in one send: what fits in an IPv4 packet after its and UDP's headers.
#[cfg(any(target_os = "linux", windows))]
const MAX_SEND: usize = 65_507;

/// How many of these datagrams, from the first on, one send with segmentation carries:
/// those to the same address with the same size, of which the last may be shorter.
#[cfg(any(target_os = "linux", windows))]
fn joined(packets: &[Datagram<'_>]) -> usize {
    let Some((first, others)) = packets.split_first() else {
        return 0;
    };
    let size = first.bytes.len();
    let (mut count, mut total) = (1, size);
    for packet in others.iter().take(MAX_SEGMENTS - 1) {
        let length = packet.bytes.len();
        total += length;
        // An empty datagram would vanish: nothing in a send marks where it was.
        if length == 0
            || length > size
            || total > MAX_SEND
            || packet.destination != first.destination
        {
            break;
        }
        count += 1;
        if length < size {
            break;
        }
    }
    count
}

/// Windows' UDP send offload (UDP_SEND_MSG_SIZE): it cuts one send into datagrams of the
/// size that the socket is set to. The card does it, or else Windows.
#[cfg(windows)]
mod windows_segmentation {
    use std::io;
    use std::net::UdpSocket;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock;

    /// Sets the size, or 0 for no segmentation. Fails before Windows 10 version 2004.
    pub fn cut(socket: &UdpSocket, size: u32) -> io::Result<()> {
        // SAFETY: the option value is one live u32, and its size is given.
        let result = unsafe {
            WinSock::setsockopt(
                socket.as_raw_socket() as WinSock::SOCKET,
                WinSock::IPPROTO_UDP,
                WinSock::UDP_SEND_MSG_SIZE,
                (&raw const size).cast(),
                size_of::<u32>() as i32,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Whether a send failed because of the segmentation. Nothing went out then.
    pub fn refused(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(
                WinSock::WSAEINVAL
                    | WinSock::WSAEMSGSIZE
                    | WinSock::WSAENOPROTOOPT
                    | WinSock::WSAEOPNOTSUPP
            )
        )
    }
}

/// Linux's UDP segmentation offload (UDP_SEGMENT): one message with many datagrams of one
/// size goes through the kernel once, and the card, or else the kernel, cuts it.
#[cfg(target_os = "linux")]
mod linux_segmentation {
    use std::io;
    use std::mem::{offset_of, size_of};
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    /// Whether the kernel knows the option. One before 4.18 doesn't look at it in a
    /// message, and would send all datagrams as a single one.
    pub fn known(socket: &UdpSocket) -> bool {
        let mut size: libc::c_int = 0;
        let mut length = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: size and length are live and describe each other.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_UDP,
                libc::UDP_SEGMENT,
                (&raw mut size).cast(),
                &mut length,
            )
        };
        result == 0
    }

    /// Whether a send failed because of the segmentation: a card without checksum offload
    /// or an IPsec route (EIO), or datagrams larger than the MTU (EINVAL, EMSGSIZE). Nothing
    /// went out then. An ICMP error can be EMSGSIZE too; without segmentation it does no harm.
    pub fn refused(error: &io::Error) -> bool {
        matches!(
            error.raw_os_error(),
            Some(libc::EIO | libc::EINVAL | libc::EMSGSIZE)
        )
    }

    /// The control message that tells the size of the datagrams.
    #[repr(C)]
    pub struct Control {
        header: libc::cmsghdr,
        size: u16,
    }
    impl Control {
        pub fn new(size: usize) -> Self {
            // SAFETY: zero is valid for its integers; some C libraries pad the header.
            let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
            header.cmsg_len = (offset_of!(Self, size) + size_of::<u16>()) as _;
            header.cmsg_level = libc::SOL_UDP;
            header.cmsg_type = libc::UDP_SEGMENT;
            Self {
                header,
                size: size as u16,
            }
        }
    }
}

/// A socket for the one unicast receiver. It connects on its first send, and
/// again on the next send after a connect fails, so a receiver with no route
/// yet fails each send, as an unconnected socket did, not the constructor.
struct ReceiverSocket {
    socket: UdpSocket,
    address: SocketAddrV4,
    connected: Cell<bool>,
    /// Whether the OS cuts one send into datagrams (segmentation offload). False from the
    /// first refusal on.
    #[cfg(any(target_os = "linux", windows))]
    segmentation: Cell<bool>,
    /// A program on this computer gets a send with segmentation faster than it can read,
    /// and its buffer holds only some of a large frame. False only in tests.
    #[cfg(any(target_os = "linux", windows))]
    spares_this_computer: Cell<bool>,
    /// The size that Windows cuts every send into, or 0.
    #[cfg(windows)]
    message_size: Cell<u32>,
    /// Whether the sender reads what the receiver answers (`receive`).
    #[cfg(windows)]
    answers_read: Cell<bool>,
    /// A report that arrived part way through a batch, for the next one to raise.
    #[cfg(target_os = "linux")]
    reported: Cell<Option<io::Error>>,
    /// Sends in a row that failed with nothing queued to say why.
    #[cfg(target_os = "linux")]
    unexplained: Cell<u8>,
}
impl ReceiverSocket {
    fn open(address: SocketAddrV4) -> io::Result<Self> {
        let socket = open_socket()?;
        #[cfg(target_os = "linux")]
        linux_errors::enable(&socket)?;
        Ok(Self {
            #[cfg(target_os = "linux")]
            segmentation: Cell::new(linux_segmentation::known(&socket)),
            #[cfg(windows)]
            segmentation: Cell::new(windows_segmentation::cut(&socket, 0).is_ok()),
            #[cfg(any(target_os = "linux", windows))]
            spares_this_computer: Cell::new(true),
            #[cfg(windows)]
            message_size: Cell::new(0),
            socket,
            address,
            connected: Cell::new(false),
            #[cfg(windows)]
            answers_read: Cell::new(false),
            #[cfg(target_os = "linux")]
            reported: Cell::new(None),
            #[cfg(target_os = "linux")]
            unexplained: Cell::new(0),
        })
    }

    /// This socket, connected.
    fn connected(&self) -> io::Result<&Self> {
        if !self.connected.get() {
            self.socket.connect(self.address)?;
            #[cfg(any(target_os = "linux", windows))]
            if self.spares_this_computer.get() && self.on_this_computer() {
                self.segmentation.set(false);
            }
            self.connected.set(true);
        }
        Ok(self)
    }

    /// Whether the receiver is a program on this computer: one can bind only its own
    /// addresses.
    #[cfg(any(target_os = "linux", windows))]
    fn on_this_computer(&self) -> bool {
        UdpSocket::bind((*self.address.ip(), 0)).is_ok()
    }

    /// How many of these datagrams the next send carries, if they go out in a batch.
    #[cfg(any(target_os = "linux", windows))]
    fn in_one_send(&self, packets: &[Datagram<'_>]) -> usize {
        if self.segmentation.get() {
            joined(packets)
        } else {
            packets.len().min(1)
        }
    }

    /// Have Windows cut every send from now on, which takes a call only for a new size.
    #[cfg(windows)]
    fn cut(&self, size: usize) -> io::Result<()> {
        let size = size as u32;
        if self.message_size.get() != size {
            windows_segmentation::cut(&self.socket, size)?;
            self.message_size.set(size);
        }
        Ok(())
    }

    /// Send the first of these datagrams, and with segmentation all that go with it.
    #[cfg(windows)]
    fn send(&self, packets: &[Datagram<'_>]) -> io::Result<usize> {
        let first = &packets[0];
        let packets = &packets[..self.in_one_send(packets)];
        if packets.len() == 1 {
            // What an earlier send was cut into would cut a longer datagram too.
            if first.bytes.len() > self.message_size.get() as usize {
                self.cut(0)?;
            }
            return send_one(Route::Receiver(self), first);
        }
        let sent = self.cut(first.bytes.len()).and_then(|()| {
            let mut buffers = [io::IoSlice::new(&[]); MAX_SEGMENTS];
            for (buffer, packet) in buffers.iter_mut().zip(packets) {
                *buffer = io::IoSlice::new(packet.bytes);
            }
            socket2::SockRef::from(&self.socket).send_vectored(&buffers[..packets.len()])
        });
        let bytes: usize = packets.iter().map(|p| p.bytes.len()).sum();
        match sent {
            Ok(sent) if sent == bytes => Ok(packets.len()),
            Ok(_) => Err(short_write()),
            Err(error) if windows_segmentation::refused(&error) => {
                // Nothing went out. The same datagrams go again, each in its own send.
                self.segmentation.set(false);
                self.cut(0)?;
                Err(io::ErrorKind::Interrupted.into())
            }
            Err(error) => Err(refused_not_reset(error)),
        }
    }

    /// Take every datagram and every report that is waiting. All reports are
    /// taken, so none is left for after the receiver is back.
    fn receive(&self, each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        #[cfg(windows)]
        self.answers_read.set(true);
        #[cfg(target_os = "linux")]
        self.take_reported_error()?;
        self.read_waiting(each)
    }

    fn read_waiting(&self, each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        if !self.connected.get() {
            return Ok(());
        }
        let mut gone = None;
        let mut datagram = [0u8; 2048];
        for _ in 0..64 {
            match self.socket.recv(&mut datagram) {
                Ok(size) => each(&datagram[..size]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    if let Some(error) = self.receiver_gone(error) {
                        gone.get_or_insert(error);
                    }
                }
            }
        }
        gone.map_or(Ok(()), Err)
    }

    /// What a failed read says about the receiver, if it says it is gone. Linux
    /// fails a read for any ICMP error, and only its queue tells them apart.
    #[cfg(target_os = "linux")]
    fn receiver_gone(&self, _: io::Error) -> Option<io::Error> {
        match linux_errors::read(&self.socket) {
            linux_errors::Reports::ReceiverGone(error) => Some(error),
            _ => None,
        }
    }
    #[cfg(windows)]
    fn receiver_gone(&self, error: io::Error) -> Option<io::Error> {
        // A datagram larger than the buffer says nothing about the receiver.
        const WSAEMSGSIZE: i32 = 10040;
        (error.raw_os_error() != Some(WSAEMSGSIZE)).then(|| refused_not_reset(error))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    fn receiver_gone(&self, error: io::Error) -> Option<io::Error> {
        unreachable(&error).then_some(error)
    }

    /// Raise the report the last batch kept. Whatever was queued since tells of
    /// the same datagrams, so it is taken too: none is left for after the
    /// receiver is back.
    #[cfg(target_os = "linux")]
    fn take_reported_error(&self) -> io::Result<()> {
        match self.reported.take() {
            Some(error) => {
                linux_errors::read(&self.socket);
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// What one submission of datagrams came to. An ICMP error fails
    /// the next send before its datagram goes out, so that datagram is always
    /// still to send. A report that the receiver is gone fails a batch before
    /// its first datagram; later on, the batch finishes and the next one raises
    /// it, so no frame is cut short or sent twice. An error about one datagram
    /// only, such as time exceeded, fails nothing.
    #[cfg(target_os = "linux")]
    fn settle(
        &self,
        result: io::Result<usize>,
        submitted: &[Datagram<'_>],
        batch_started: bool,
    ) -> io::Result<usize> {
        use linux_errors::Reports;
        const UNEXPLAINED_RETRIES: u8 = 3;
        let unexplained = self.unexplained.take();
        let submit_again = || Err(io::ErrorKind::Interrupted.into());
        let report = |error| {
            if batch_started {
                self.reported.set(Some(error));
                submit_again()
            } else {
                Err(error)
            }
        };
        match result {
            Ok(sent) => {
                // sendmmsg stops at an error but does not say which.
                if sent < submitted.len()
                    && let Reports::ReceiverGone(error) = linux_errors::read(&self.socket)
                {
                    self.reported.set(Some(error));
                }
                Ok(sent)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Err(error)
            }
            // A full device queue dropped the first send, with all its datagrams. Without
            // IP_RECVERR Linux calls that sent, and a late frame is worth no more than a
            // lost one.
            Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                Ok(self.in_one_send(submitted))
            }
            Err(error) => match linux_errors::read(&self.socket) {
                Reports::ReceiverGone(error) => report(error),
                Reports::OtherOnly => submit_again(),
                // Datagrams from the receiver, which nothing reads, share the
                // queue's space: they may have kept the reason out of it.
                Reports::None if self.drop_received() => report(error),
                // Linux queues an error, then fails the next send: a read in
                // between leaves a failure whose reason is already dealt with.
                // One that stays, such as no route, is the send's own.
                Reports::None if unexplained < UNEXPLAINED_RETRIES => {
                    self.unexplained.set(unexplained + 1);
                    submit_again()
                }
                Reports::None => Err(error),
            },
        }
    }

    /// Drops the receiver's own datagrams, and says whether there were any.
    #[cfg(target_os = "linux")]
    fn drop_received(&self) -> bool {
        let mut dropped = false;
        while self.socket.recv(&mut [0u8; 1]).is_ok() {
            dropped = true;
        }
        dropped
    }

    /// Windows reports a receiver's ICMP port-unreachable on the socket's next
    /// receive, as WSAECONNRESET, where Linux and macOS report it on the next
    /// send. Receive what is waiting before sending, so the send reports it.
    /// Unless the sender reads the receiver's own datagrams, they are dropped.
    #[cfg(windows)]
    fn take_reported_error(&self) -> io::Result<()> {
        if self.answers_read.get() {
            return Ok(());
        }
        self.read_waiting(&mut |_| {})
    }
}

/// Linux's extended socket errors. A connected UDP socket is told of a closed
/// port, but of a host that does not answer (ICMP host unreachable, also what
/// the kernel sends itself when ARP fails) only with IP_RECVERR. That option
/// also queues each ICMP error on the socket. The queue is what tells a missing
/// host from an expired TTL, since both fail a send with EHOSTUNREACH.
#[cfg(target_os = "linux")]
mod linux_errors {
    use std::io;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    const ICMP_DEST_UNREACH: u8 = 3;
    const ICMP_FRAG_NEEDED: u8 = 4;

    pub enum Reports {
        None,
        /// ICMP errors, but none that says the receiver is gone.
        OtherOnly,
        ReceiverGone(io::Error),
    }

    pub fn enable(socket: &UdpSocket) -> io::Result<()> {
        let on: libc::c_int = 1;
        // SAFETY: the option value is one live c_int, and its size is given.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVERR,
                (&raw const on).cast(),
                std::mem::size_of_val(&on) as _,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Empties the error queue, which also clears the error the next send would
    /// fail with. The socket's receive buffer bounds the queue: past that Linux
    /// drops entries but still fails the next send, which empties it here.
    pub fn read(socket: &UdpSocket) -> Reports {
        let mut reports = Reports::None;
        while let Some(error) = next(socket) {
            if error.ee_origin != libc::SO_EE_ORIGIN_ICMP {
                continue;
            }
            let gone = error.ee_type == ICMP_DEST_UNREACH && error.ee_code != ICMP_FRAG_NEEDED;
            if gone {
                reports =
                    Reports::ReceiverGone(io::Error::from_raw_os_error(error.ee_errno as i32));
            } else if matches!(reports, Reports::None) {
                reports = Reports::OtherOnly;
            }
        }
        reports
    }

    fn next(socket: &UdpSocket) -> Option<libc::sock_extended_err> {
        // Room for the error and the offender's address; u64 aligns the headers.
        let mut control = [0u64; 16];
        // Linux needs no room for the datagram that failed. QEMU does, when it runs
        // the program for another CPU: without any it returns 0 and never asks Linux.
        let mut payload = [0u8; 1];
        let mut iovec = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: an all-zero msghdr is valid: null pointers and zero lengths.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &raw mut iovec;
        message.msg_iovlen = 1;
        loop {
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = std::mem::size_of_val(&control) as _;
            // SAFETY: message points at the live control buffer and at one live
            // iovec with its byte, so the kernel writes only to the three of them.
            let result = unsafe {
                libc::recvmsg(
                    socket.as_raw_fd(),
                    &mut message,
                    (libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) as u32,
                )
            };
            if result >= 0 {
                break;
            }
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return None;
            }
        }
        // SAFETY: the kernel filled control with msg_controllen bytes of whole
        // headers, which the CMSG macros walk. An IP_RECVERR header's data
        // starts with a sock_extended_err, read unaligned.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                if (*header).cmsg_level == libc::IPPROTO_IP
                    && (*header).cmsg_type == libc::IP_RECVERR
                {
                    return Some(std::ptr::read_unaligned(libc::CMSG_DATA(header).cast()));
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }
        None
    }
}

/// The socket a run of datagrams goes out on.
#[derive(Clone, Copy)]
enum Route<'a> {
    /// Connected to the receiver: send without an address.
    Receiver(&'a ReceiverSocket),
    /// Unconnected: send to each datagram's own address.
    Groups(&'a UdpSocket),
}
impl<'a> Route<'a> {
    fn socket(self) -> &'a UdpSocket {
        match self {
            Self::Receiver(receiver) => &receiver.socket,
            Self::Groups(socket) => socket,
        }
    }
}

/// The OS's report that the receiver is gone. It must reach the caller even
/// after part of a batch went out: the OS reports it once, and an accepted
/// prefix would hide it.
fn unreachable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

/// Windows reports a receiver's ICMP port-unreachable on a connected UDP socket
/// as WSAECONNRESET, where Linux and macOS report ECONNREFUSED. Report both as
/// refused: on UDP a reset can mean nothing else.
fn refused_not_reset(error: io::Error) -> io::Error {
    #[cfg(windows)]
    {
        const WSAECONNRESET: i32 = 10054;
        const WSAECONNREFUSED: i32 = 10061;
        if error.raw_os_error() == Some(WSAECONNRESET) {
            return io::Error::from_raw_os_error(WSAECONNREFUSED);
        }
    }
    error
}

/// A transport error as Python's `OSError`. An error from the OS keeps its
/// number, so Python raises the matching subclass (`ConnectionRefusedError`
/// for ECONNREFUSED) with `errno` set. An error of the transport's own, such
/// as a missed deadline, stays a plain `OSError` with its message.
pub fn os_error(error: io::Error) -> PyErr {
    match error.raw_os_error() {
        Some(code) => {
            // Python adds the number itself: "[Errno 111] Connection refused".
            let message = error.to_string();
            let description = message
                .strip_suffix(&format!(" (os error {code})"))
                .unwrap_or(&message)
                .to_owned();
            PyOSError::new_err((code, description))
        }
        None => PyOSError::new_err(error),
    }
}

/// What a failed send raises in Python: `ValueError` for a frame that the sender's
/// own checks refuse, and `OSError` for the rest. The OS can say "invalid argument"
/// too (EINVAL, WSAEINVAL), which says nothing about the frame: only its error has a
/// number.
pub fn send_error(error: io::Error) -> PyErr {
    if error.kind() == io::ErrorKind::InvalidInput && error.raw_os_error().is_none() {
        PyValueError::new_err(error.to_string())
    } else {
        os_error(error)
    }
}

fn open_socket() -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_nonblocking(true)?;
    socket.set_multicast_ttl_v4(1)?;
    Ok(socket)
}

/// What one batch tells the kernel: an iovec for each datagram, and the rest for each
/// send, which carries one or more of them.
#[cfg(target_os = "linux")]
struct BatchStorage {
    iovecs: Vec<libc::iovec>,
    addresses: Vec<libc::sockaddr_in>,
    controls: Vec<linux_segmentation::Control>,
    headers: Vec<libc::mmsghdr>,
}
// SAFETY: pointer fields are cleared after each synchronous syscall. Access is
// exclusive through RefCell under the engine mutex; nothing dereferences stored
// descriptors outside linux_batch, and no descriptor escapes this module.
#[cfg(target_os = "linux")]
unsafe impl Send for BatchStorage {}

pub struct SocketTransport {
    receiver: Option<ReceiverSocket>,
    groups: Option<UdpSocket>,
    pub batched: bool,
    pub batch_size: usize,
    pub syscalls: std::cell::Cell<u64>,
    pub readiness_waits: std::cell::Cell<u64>,
    #[cfg(target_os = "linux")]
    storage: std::cell::RefCell<BatchStorage>,
}
impl SocketTransport {
    /// Every socket the transport holds, or an error once it is closed.
    fn sockets(&self) -> io::Result<impl Iterator<Item = &UdpSocket>> {
        if self.closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "socket closed"));
        }
        Ok(self
            .receiver
            .iter()
            .map(|receiver| &receiver.socket)
            .chain(self.groups.as_ref()))
    }

    pub fn set_broadcast(&self, enabled: bool) -> io::Result<()> {
        self.sockets()?
            .try_for_each(|socket| socket.set_broadcast(enabled))
    }
    pub fn broadcast(&self) -> io::Result<bool> {
        // set_broadcast sets every socket alike, so any one answers.
        match self.sockets()?.next() {
            Some(socket) => socket.broadcast(),
            None => Ok(false),
        }
    }

    /// Test seam: all multicast uses the loopback interface, never the LAN.
    pub fn loopback_multicast(&self) -> io::Result<()> {
        self.sockets()?.try_for_each(|socket| {
            socket2::SockRef::from(socket).set_multicast_if_v4(&Ipv4Addr::LOCALHOST)?;
            socket.set_multicast_loop_v4(true)
        })
    }

    pub fn new(destinations: Destinations, batched: bool, batch_size: usize) -> io::Result<Self> {
        if batch_size == 0 || batch_size > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid batch size",
            ));
        }
        let (receiver, groups) = match destinations {
            Destinations::Groups => (None, Some(open_socket()?)),
            Destinations::Receiver(address) => (Some(ReceiverSocket::open(address)?), None),
            Destinations::ReceiverAndGroups(address) => {
                (Some(ReceiverSocket::open(address)?), Some(open_socket()?))
            }
        };
        Ok(Self {
            receiver,
            groups,
            batched,
            batch_size,
            syscalls: std::cell::Cell::new(0),
            readiness_waits: std::cell::Cell::new(0),
            #[cfg(target_os = "linux")]
            storage: std::cell::RefCell::new(BatchStorage {
                // SAFETY: all-zero sockaddr/iovec/msghdr have valid scalar and
                // null pointer representations. Fields are filled before use.
                iovecs: (0..batch_size)
                    .map(|_| unsafe { std::mem::zeroed() })
                    .collect(),
                addresses: (0..batch_size)
                    .map(|_| unsafe { std::mem::zeroed() })
                    .collect(),
                controls: (0..batch_size)
                    .map(|_| linux_segmentation::Control::new(0))
                    .collect(),
                headers: (0..batch_size)
                    .map(|_| unsafe { std::mem::zeroed() })
                    .collect(),
            }),
        })
    }
    fn closed(&self) -> bool {
        self.receiver.is_none() && self.groups.is_none()
    }
    fn to_receiver(&self, destination: SocketAddrV4) -> bool {
        self.receiver
            .as_ref()
            .is_some_and(|receiver| receiver.address == destination)
    }
    fn route(&self, destination: SocketAddrV4) -> io::Result<Route<'_>> {
        match (&self.receiver, &self.groups) {
            (Some(receiver), _) if receiver.address == destination => {
                Ok(Route::Receiver(receiver.connected()?))
            }
            (_, Some(groups)) => Ok(Route::Groups(groups)),
            (None, None) => Err(io::Error::new(io::ErrorKind::NotConnected, "closed socket")),
            (Some(_), None) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no socket for this destination",
            )),
        }
    }
    fn wait(&self, socket: &UdpSocket, deadline: Instant) -> io::Result<()> {
        self.readiness_waits.set(self.readiness_waits.get() + 1);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP deadline"));
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let mut fd = libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let timeout = remaining.as_millis().max(1).min(i32::MAX as u128) as i32;
            // SAFETY: fd points to one initialized pollfd for the duration of poll.
            let result = unsafe { libc::poll(&mut fd, 1, timeout) };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
            if result == 0 {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "UDP deadline"));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = socket;
            std::thread::sleep(remaining.min(std::time::Duration::from_millis(1)));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn linux_batch(&self, route: Route<'_>, packets: &[Datagram<'_>]) -> io::Result<usize> {
        use std::os::fd::AsRawFd;
        let mut storage = self.storage.borrow_mut();
        let BatchStorage {
            iovecs,
            addresses,
            controls,
            headers,
        } = &mut *storage;
        for (iovec, packet) in iovecs.iter_mut().zip(packets) {
            *iovec = libc::iovec {
                iov_base: packet.bytes.as_ptr() as *mut _,
                iov_len: packet.bytes.len(),
            };
        }
        let in_one_send = |packets| match route {
            Route::Receiver(receiver) => receiver.in_one_send(packets),
            // A multicast group takes one universe. A broadcast reaches this computer's
            // programs too, which segmentation spares.
            Route::Groups(_) => 1,
        };
        let (mut sends, mut start) = (0, 0);
        while start < packets.len() {
            let count = in_one_send(&packets[start..]);
            // SAFETY: null optional pointers and zero scalar fields are valid.
            headers[sends] = unsafe { std::mem::zeroed() };
            let header = &mut headers[sends].msg_hdr;
            // A connected socket sends to its peer: it takes no address.
            if let Route::Groups(_) = route {
                let destination = packets[start].destination;
                addresses[sends] = libc::sockaddr_in {
                    sin_family: libc::AF_INET as _,
                    sin_port: destination.port().to_be(),
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(destination.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                header.msg_name = (&raw mut addresses[sends]).cast();
                header.msg_namelen = std::mem::size_of::<libc::sockaddr_in>() as _;
            }
            if count > 1 {
                controls[sends] = linux_segmentation::Control::new(packets[start].bytes.len());
                header.msg_control = (&raw mut controls[sends]).cast();
                header.msg_controllen = std::mem::size_of::<linux_segmentation::Control>() as _;
            }
            header.msg_iov = iovecs[start..].as_mut_ptr();
            header.msg_iovlen = count as _;
            start += count;
            sends += 1;
        }
        let headers = &mut headers[..sends];
        // SAFETY: headers, addresses, controls, iovecs and borrowed packet bytes are
        // stable through this synchronous call; kernel only reads borrowed payload bytes.
        let result = unsafe {
            libc::sendmmsg(
                route.socket().as_raw_fd(),
                headers.as_mut_ptr(),
                sends as _,
                libc::MSG_DONTWAIT as u32,
            )
        };
        let error = if result < 0 {
            Some(io::Error::last_os_error())
        } else {
            None
        };
        // Do not retain borrowed payload addresses or self-relative pointers.
        for iovec in &mut iovecs[..packets.len()] {
            iovec.iov_base = std::ptr::null_mut();
        }
        for header in headers.iter_mut() {
            header.msg_hdr.msg_name = std::ptr::null_mut();
            header.msg_hdr.msg_control = std::ptr::null_mut();
            header.msg_hdr.msg_iov = std::ptr::null_mut();
        }
        if let Some(error) = error {
            if let Route::Receiver(receiver) = route
                && receiver.in_one_send(packets) > 1
                && linux_segmentation::refused(&error)
            {
                // Nothing went out. The same datagrams go again, each in its own send.
                receiver.segmentation.set(false);
                return Err(io::ErrorKind::Interrupted.into());
            }
            return Err(error);
        }
        let mut sent = 0;
        for header in headers.iter().take(result as usize) {
            let end = sent + in_one_send(&packets[sent..]);
            let bytes: usize = packets[sent..end].iter().map(|p| p.bytes.len()).sum();
            if header.msg_len as usize != bytes {
                return if sent > 0 {
                    Ok(sent)
                } else {
                    Err(short_write())
                };
            }
            sent = end;
        }
        Ok(sent)
    }
}
/// Send one datagram in a send of its own.
fn send_one(route: Route<'_>, packet: &Datagram<'_>) -> io::Result<usize> {
    let written = match route {
        Route::Receiver(receiver) => receiver.socket.send(packet.bytes),
        Route::Groups(socket) => socket.send_to(packet.bytes, packet.destination),
    }
    .map_err(refused_not_reset)?;
    complete_datagram(written, packet.bytes.len())
}
impl DatagramTransport for SocketTransport {
    fn send_batch(&mut self, packets: &[Datagram<'_>], deadline: Instant) -> io::Result<usize> {
        if self.closed() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "closed socket"));
        }
        // Only a batch to the receiver takes its report: a batch to the groups
        // (E1.31 discovery) may have its errors dropped, and the report with them.
        #[cfg(any(target_os = "linux", windows))]
        if let Some(receiver) = &self.receiver
            && packets.iter().any(|p| p.destination == receiver.address)
        {
            receiver.take_reported_error()?;
        }
        // The socket the last submission used, for the readiness wait after it
        // would block.
        let last_socket = Cell::new(None::<&UdpSocket>);
        drive_batch(
            packets.len(),
            self.batch_size,
            deadline,
            Instant::now,
            |offset, end| {
                self.syscalls.set(self.syscalls.get() + 1);
                // One submission goes out one socket: stop the run where the
                // datagrams switch between the receiver and the groups.
                let to_receiver = self.to_receiver(packets[offset].destination);
                let route = self.route(packets[offset].destination)?;
                last_socket.set(Some(route.socket()));
                let run = packets[offset..end]
                    .iter()
                    .take_while(|p| self.to_receiver(p.destination) == to_receiver)
                    .count();
                let run = &packets[offset..offset + run];
                #[cfg(target_os = "linux")]
                {
                    // For a single datagram sendmmsg costs more than a plain send.
                    let (result, submitted) = if self.batched && run.len() > 1 {
                        (self.linux_batch(route, run), run)
                    } else {
                        (send_one(route, &run[0]), &run[..1])
                    };
                    match (route, &self.receiver) {
                        (Route::Receiver(_), Some(receiver)) => {
                            receiver.settle(result, submitted, offset > 0)
                        }
                        _ => result,
                    }
                }
                #[cfg(windows)]
                match route {
                    Route::Receiver(receiver) if self.batched => receiver.send(run),
                    _ => send_one(route, &run[0]),
                }
                #[cfg(not(any(target_os = "linux", windows)))]
                send_one(route, &run[0])
            },
            |deadline| match last_socket.get() {
                Some(socket) => self.wait(socket, deadline),
                None => Err(io::Error::new(io::ErrorKind::NotConnected, "closed socket")),
            },
        )
    }

    fn receive(&mut self, each: &mut dyn FnMut(&[u8])) -> io::Result<()> {
        match &self.receiver {
            Some(receiver) => receiver.receive(each),
            None => Ok(()),
        }
    }

    fn close(&mut self) {
        self.receiver.take();
        self.groups.take();
    }
}

pub struct MemoryTransport {
    pub capture: bool,
    pub packets: Vec<(Vec<u8>, String)>,
}
impl DatagramTransport for MemoryTransport {
    fn send_batch(&mut self, packets: &[Datagram<'_>], _: Instant) -> io::Result<usize> {
        if self.capture {
            self.packets.extend(
                packets
                    .iter()
                    .map(|p| (p.bytes.to_vec(), p.destination.to_string())),
            );
        }
        Ok(packets.len())
    }
    fn close(&mut self) {}
}

fn complete_datagram(written: usize, expected: usize) -> io::Result<usize> {
    if written == expected {
        Ok(1)
    } else {
        Err(short_write())
    }
}
fn short_write() -> io::Error {
    io::Error::new(io::ErrorKind::WriteZero, "short UDP write")
}
/// Shared retry policy, with injectable syscall/readiness/monotonic clock for tests.
fn drive_batch(
    count: usize,
    batch_size: usize,
    deadline: Instant,
    now: impl Fn() -> Instant,
    mut submit: impl FnMut(usize, usize) -> io::Result<usize>,
    mut wait: impl FnMut(Instant) -> io::Result<()>,
) -> io::Result<usize> {
    let mut accepted = 0;
    while accepted < count {
        if now() >= deadline {
            return if accepted > 0 {
                Ok(accepted)
            } else {
                Err(io::Error::new(io::ErrorKind::TimedOut, "UDP deadline"))
            };
        }
        let end = (accepted + batch_size).min(count);
        let result = match submit(accepted, end) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => match wait(deadline) {
                Ok(()) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            },
            result => result,
        };
        match result {
            Ok(n) if n > 0 && n <= end - accepted => accepted += n,
            Ok(_) => {
                return if accepted > 0 {
                    Ok(accepted)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "invalid UDP progress",
                    ))
                };
            }
            Err(e) => {
                return if accepted > 0 && !unreachable(&e) {
                    Ok(accepted)
                } else {
                    Err(e)
                };
            }
        }
    }
    Ok(accepted)
}
#[cfg(test)]
#[path = "../tests/transport.rs"]
mod tests;
