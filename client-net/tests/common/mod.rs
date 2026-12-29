//! Shared helpers for the client-net integration tests.

use anyhow::Result;
use harmony_client_lib::Device;
use harmony_client_net::DesktopConnection;
use std::net::SocketAddr;

/// Connect `device` to the server at `addr`, giving the explicit consent a new
/// identity needs: if the server reports the identity unknown (a fresh device
/// on a fresh server), register it. The tests stand in for the user's
/// confirmation that the join prompt would ask for, so the returned connection
/// has a confirmed identity and is ready for RPCs.
pub async fn connect(addr: SocketAddr, device: Device) -> Result<DesktopConnection> {
    let mut conn = DesktopConnection::connect(addr, device).await?;
    if conn.is_identity_unknown() {
        conn.register_identity().await?;
    }
    Ok(conn)
}
