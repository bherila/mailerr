//! Tells systemd how the service is doing, when it runs under systemd.

use std::os::unix::net::UnixDatagram;

/// Sends a state such as `READY=1`. Does nothing outside systemd.
pub fn notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = UnixDatagram::unbound().and_then(|socket| {
        socket.set_nonblocking(true)?;
        socket.send_to(state.as_bytes(), &path)
    });
    if let Err(err) = sent {
        tracing::warn!("cannot reach systemd: {err}");
    }
}
