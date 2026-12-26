//! One association of the kernel's SCTP on tokio: its socket, and a reader that puts messages
//! together.

use std::io;
use std::os::fd::{AsRawFd, RawFd};

use tokio::io::unix::AsyncFd;

use crate::kernel::{
    KernelSctpSocket, SCTP_ASSOC_CHANGE, SCTP_CANT_STR_ASSOC, SCTP_COMM_LOST, SCTP_RESTART,
    SCTP_SENDER_DRY_EVENT, SCTP_SHUTDOWN_COMP, SCTP_SHUTDOWN_EVENT,
};
use crate::{NextgcoreSctpInfo, SctpError, MSG_EOR, MSG_NOTIFICATION};

/// Borrowed-fd shim so a tokio [`AsyncFd`] can track readiness on a descriptor
/// *without owning* it. The real `OwnedFd` lives in the [`KernelSctpSocket`]
/// behind an `Arc`; dropping the `AsyncFd` only deregisters from the reactor
/// and must not close the socket (the `Arc` does that).
pub(crate) struct FdRef(pub(crate) RawFd);

impl AsRawFd for FdRef {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

/// The socket of an association. `afd` goes first, so it never tracks a closed descriptor.
pub(crate) struct Socket {
    afd: AsyncFd<FdRef>,
    pub(crate) sock: KernelSctpSocket,
}

impl Socket {
    pub(crate) fn new(sock: KernelSctpSocket) -> io::Result<Self> {
        sock.set_nonblocking(true).map_err(to_io)?;
        let afd = AsyncFd::new(FdRef(sock.as_raw_fd()))?;
        Ok(Self { afd, sock })
    }

    pub(crate) fn send_now(&self, stream_id: u16, ppid: u32, data: &[u8]) -> io::Result<()> {
        self.sock
            .send(data, ppid, stream_id)
            .map(|_| ())
            .map_err(to_io)
    }

    /// Sends as soon as there is room. Nothing is sent when the future is dropped.
    pub(crate) async fn send(&self, stream_id: u16, ppid: u32, data: &[u8]) -> io::Result<()> {
        loop {
            let mut ready = self.afd.writable().await?;
            // An error of `try_io` itself: no room yet, and the readiness is cleared.
            if let Ok(done) = ready.try_io(|_| self.send_now(stream_id, ppid, data)) {
                return done;
            }
        }
    }
}

fn to_io(e: SctpError) -> io::Error {
    match e {
        SctpError::SendFailed(e) | SctpError::ReceiveFailed(e) | SctpError::SockoptFailed(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// What [`Reader`] found.
#[derive(Debug)]
pub(crate) enum Read {
    /// A whole message.
    Message {
        stream_id: u16,
        /// As the peer sent it; 0 if it named none.
        ppid: u32,
        data: Vec<u8>,
    },
    /// The peer has acknowledged everything ([`KernelSctpSocket::notify_when_dry`]).
    Dry,
    /// The peer restarted the association (RFC 9260 §5.2.2).
    Restarted,
}

/// Reads messages. One larger than the buffer arrives in pieces: every piece but the last has
/// MSG_EOR clear (RFC 6458 §8.1.20 / §5.3.4). They are gathered here, under the FIRST piece's
/// stream and PPID (#510), up to a limit, so a peer cannot grow it at will.
pub(crate) struct Reader {
    buffer_len: usize,
    /// The longest message that is put together.
    pub(crate) limit: usize,
    partial: Option<(Vec<u8>, NextgcoreSctpInfo)>,
}

impl Reader {
    pub(crate) fn new(buffer_len: usize, limit: usize) -> Self {
        Self {
            buffer_len,
            limit,
            partial: None,
        }
    }

    /// The next message or event. The error says why there are no more. Loses nothing when the
    /// future is dropped.
    pub(crate) async fn next(&mut self, socket: &Socket) -> Result<Read, String> {
        loop {
            let mut ready = match socket.afd.readable().await {
                Ok(ready) => ready,
                Err(e) => return Err(format!("readiness error: {e}")),
            };
            // An error of `try_io` itself: nothing there, and the readiness is cleared.
            if let Ok(received) = ready.try_io(|_| self.receive(&socket.sock)) {
                if let Some(read) = self.sort(received)? {
                    return Ok(read);
                }
            }
        }
    }

    /// The same for what is there now. `None` when nothing more is.
    pub(crate) fn next_now(&mut self, socket: &Socket) -> Result<Option<Read>, String> {
        loop {
            let received = self.receive(&socket.sock);
            if matches!(&received, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return Ok(None);
            }
            if let Some(read) = self.sort(received)? {
                return Ok(Some(read));
            }
        }
    }

    /// Whether the first pieces of a message are here and not the last.
    pub(crate) fn is_in_a_message(&self) -> bool {
        self.partial.is_some()
    }

    fn receive(&self, sock: &KernelSctpSocket) -> io::Result<(Vec<u8>, NextgcoreSctpInfo, i32)> {
        let mut buffer = vec![0u8; self.buffer_len];
        let (n, info, flags) = sock.recv_msg(&mut buffer).map_err(to_io)?;
        buffer.truncate(n);
        Ok((buffer, info, flags))
    }

    fn sort(
        &mut self,
        received: io::Result<(Vec<u8>, NextgcoreSctpInfo, i32)>,
    ) -> Result<Option<Read>, String> {
        let (piece, info, flags) = received.map_err(|e| format!("recv error: {e}"))?;
        if piece.is_empty() {
            // SOCK_STREAM EOF: peer performed an orderly shutdown.
            return Err("peer shutdown (EOF)".to_string());
        }
        if flags & MSG_NOTIFICATION != 0 {
            if is_close_notification(&piece) {
                return Err("SCTP association down".to_string());
            }
            if is_restart_notification(&piece) {
                return Ok(Some(Read::Restarted));
            }
            // Others (e.g. COMM_UP): nothing to deliver.
            return Ok(
                (notification_type(&piece) == Some(SCTP_SENDER_DRY_EVENT)).then_some(Read::Dry)
            );
        }
        let (data, info) = match self.partial.take() {
            Some((mut data, first)) => {
                data.extend_from_slice(&piece);
                (data, first)
            }
            None => (piece, info),
        };
        if flags & MSG_EOR == 0 {
            if data.len() > self.limit {
                return Err(format!(
                    "message exceeds the {}-octet reassembly limit",
                    self.limit
                ));
            }
            // More of this message to come.
            self.partial = Some((data, info));
            return Ok(None);
        }
        Ok(Some(Read::Message {
            stream_id: info.stream_no,
            ppid: info.ppid,
            data,
        }))
    }
}

/// Every notification starts with `__u16 sn_type` (kernel ABI).
fn notification_type(buf: &[u8]) -> Option<u16> {
    buf.first_chunk().map(|t| u16::from_ne_bytes(*t))
}

/// The `sac_state` of an `SCTP_ASSOC_CHANGE`. It follows `sac_type`(2) + `sac_flags`(2) +
/// `sac_length`(4), i.e. at byte offset 8.
fn association_state(buf: &[u8]) -> Option<u16> {
    if notification_type(buf) != Some(SCTP_ASSOC_CHANGE) {
        return None;
    }
    buf.get(8..10).map(|s| u16::from_ne_bytes([s[0], s[1]]))
}

/// Decide whether an SCTP event notification means the association is gone.
fn is_close_notification(buf: &[u8]) -> bool {
    notification_type(buf) == Some(SCTP_SHUTDOWN_EVENT)
        || matches!(
            association_state(buf),
            Some(SCTP_COMM_LOST | SCTP_SHUTDOWN_COMP | SCTP_CANT_STR_ASSOC)
        )
}

/// Whether a notification is `SCTP_ASSOC_CHANGE` / `SCTP_RESTART` (RFC 6458 §6.1.1): the
/// peer restarted the association, which stays up under the same id with streams
/// negotiated afresh (RFC 9260 §5.2.2).
fn is_restart_notification(buf: &[u8]) -> bool {
    association_state(buf) == Some(SCTP_RESTART)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #870 follow-up: an `SCTP_RESTART` assoc change is a restart, not a close; the other
    /// states are not restarts.
    #[test]
    fn assoc_change_restart_is_a_restart_not_a_close() {
        let change = |state: u16| {
            let mut buf = vec![0u8; 20];
            buf[0..2].copy_from_slice(&SCTP_ASSOC_CHANGE.to_ne_bytes());
            buf[8..10].copy_from_slice(&state.to_ne_bytes());
            buf
        };
        assert!(is_restart_notification(&change(SCTP_RESTART)));
        assert!(!is_close_notification(&change(SCTP_RESTART)));
        for state in [
            0u16,
            SCTP_COMM_LOST,
            SCTP_SHUTDOWN_COMP,
            SCTP_CANT_STR_ASSOC,
        ] {
            assert!(!is_restart_notification(&change(state)), "state {state}");
        }
        let mut shutdown = vec![0u8; 20];
        shutdown[0..2].copy_from_slice(&SCTP_SHUTDOWN_EVENT.to_ne_bytes());
        shutdown[8..10].copy_from_slice(&SCTP_RESTART.to_ne_bytes());
        assert!(!is_restart_notification(&shutdown), "only an assoc change");
        assert!(!is_restart_notification(&change(SCTP_RESTART)[..9]));
    }

    #[test]
    fn shutdown_event_is_close() {
        let mut buf = vec![0u8; 16];
        buf[0..2].copy_from_slice(&SCTP_SHUTDOWN_EVENT.to_ne_bytes());
        assert!(is_close_notification(&buf));
    }

    #[test]
    fn assoc_change_comm_lost_is_close() {
        let mut buf = vec![0u8; 16];
        buf[0..2].copy_from_slice(&SCTP_ASSOC_CHANGE.to_ne_bytes());
        buf[8..10].copy_from_slice(&SCTP_COMM_LOST.to_ne_bytes());
        assert!(is_close_notification(&buf));
    }

    #[test]
    fn assoc_change_comm_up_is_not_close() {
        let mut buf = vec![0u8; 16];
        buf[0..2].copy_from_slice(&SCTP_ASSOC_CHANGE.to_ne_bytes());
        // sac_state left 0 (SCTP_COMM_UP)
        assert!(!is_close_notification(&buf));
    }

    #[test]
    fn short_buffer_is_not_close() {
        assert!(!is_close_notification(&[]));
        assert!(!is_close_notification(&[0x05]));
    }
}
