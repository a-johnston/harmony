//! The connection session: the client side of the server's frame protocol as a
//! pure state machine.
//!
//! A [`Connection`] owns no socket. The front end moves frames: it feeds each
//! frame the server sends into [`Connection::handle`], and sends back whatever
//! [`ConnectionUpdate::outgoing`] returns. The state machine performs the auth
//! handshake — `Challenge` -> signed `Auth` + `IdentityChain` -> `AuthOk` +
//! `IdentityState` — and tracks the connection's lifecycle.
//!
//! Keeping it pure (no I/O, no async) means the whole handshake is testable
//! without a server, and the same code drives a desktop or a web transport.

use harmony_identity::DevicePublicKey;
use harmony_protocol::{Frame, UserId, PROTOCOL_VERSION};

use crate::device::Device;

/// Where the connection is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Waiting for the server's `Challenge`.
    AwaitingChallenge,
    /// `Auth` + `IdentityChain` sent; waiting for `AuthOk` + `IdentityState`.
    Handshaking,
    /// Handshake complete; the connection is usable.
    Connected,
    /// The handshake failed; the connection is done.
    Failed,
}

/// The folded identity the server confirmed during the handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The current root device.
    pub root: DevicePublicKey,
    /// The device keys the server associates with the user.
    pub authorized: Vec<DevicePublicKey>,
}

/// What a [`Connection`] produces in response to an incoming frame.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionUpdate {
    /// Frames to send back to the server, in order.
    pub outgoing: Vec<Frame>,
    /// State changes for the front end.
    pub events: Vec<ConnectionEvent>,
}

/// A state change the front end reacts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionEvent {
    /// The handshake completed: the device is authenticated and the server has
    /// confirmed its identity.
    Connected {
        user_id: UserId,
        identity: IdentityInfo,
    },
    /// The connection failed — the server rejected the handshake, or the peer
    /// spoke out of protocol.
    Failed { message: String },
}

/// The client side of the wire protocol, as a pure state machine.
///
/// Drive it by feeding [`Connection::handle`] each frame the server sends and
/// sending back the [`ConnectionUpdate::outgoing`] it returns. It performs the
/// auth handshake; request/response RPCs layer on once the handshake is in
/// place.
pub struct Connection<'d> {
    device: &'d Device,
    state: State,
    user_id: Option<UserId>,
    identity: Option<IdentityInfo>,
}

impl<'d> Connection<'d> {
    /// Create a connection for `device`, ready to receive the server's challenge.
    pub fn new(device: &'d Device) -> Self {
        Self {
            device,
            state: State::AwaitingChallenge,
            user_id: None,
            identity: None,
        }
    }

    /// Whether the handshake has completed.
    pub fn is_connected(&self) -> bool {
        self.state == State::Connected
    }

    /// Feed a frame from the server; returns the frames to send back and any
    /// state changes.
    pub fn handle(&mut self, frame: Frame) -> ConnectionUpdate {
        match frame {
            Frame::Error { message, .. } => self.fail(message),
            Frame::Challenge { nonce } => {
                if self.state != State::AwaitingChallenge {
                    return self.fail("challenge out of order");
                }
                self.respond_to_challenge(&nonce)
            }
            Frame::AuthOk { user_id, .. } => {
                if self.state != State::Handshaking {
                    return self.fail("auth ok out of order");
                }
                self.user_id = Some(user_id);
                self.finish_handshake()
            }
            Frame::IdentityState { root, authorized } => {
                if self.state != State::Handshaking {
                    return self.fail("identity state out of order");
                }
                self.identity = Some(IdentityInfo { root, authorized });
                self.finish_handshake()
            }
            other => self.fail(format!("unexpected frame: {other:?}")),
        }
    }

    /// Answer the server's challenge with `Auth` (the device key over the nonce)
    /// and the device's identity chain.
    fn respond_to_challenge(&mut self, nonce: &[u8]) -> ConnectionUpdate {
        let auth = Frame::Auth {
            version: PROTOCOL_VERSION,
            public_key: self.device.public_key().clone(),
            signature: self.device.sign_challenge(nonce),
        };
        let chain = Frame::IdentityChain {
            events: self.device.identity_chain(),
        };
        self.state = State::Handshaking;
        ConnectionUpdate {
            outgoing: vec![auth, chain],
            events: vec![],
        }
    }

    /// Emit `Connected` once both `AuthOk` and `IdentityState` have arrived.
    fn finish_handshake(&mut self) -> ConnectionUpdate {
        if self.state != State::Handshaking {
            return ConnectionUpdate::default();
        }
        if let (Some(user_id), Some(identity)) = (self.user_id, self.identity.take()) {
            self.state = State::Connected;
            ConnectionUpdate {
                outgoing: vec![],
                events: vec![ConnectionEvent::Connected { user_id, identity }],
            }
        } else {
            ConnectionUpdate::default()
        }
    }

    /// Mark the connection failed and report why.
    fn fail(&mut self, message: impl Into<String>) -> ConnectionUpdate {
        self.state = State::Failed;
        ConnectionUpdate {
            outgoing: vec![],
            events: vec![ConnectionEvent::Failed {
                message: message.into(),
            }],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::setup_device;

    #[test]
    fn handshake_completes_and_confirms_identity() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        let nonce = vec![9u8; 32];

        let update = conn.handle(Frame::Challenge {
            nonce: nonce.clone(),
        });
        assert_eq!(update.outgoing.len(), 2);
        assert!(update.events.is_empty());

        match &update.outgoing[0] {
            Frame::Auth {
                version,
                public_key,
                signature,
            } => {
                assert_eq!(*version, PROTOCOL_VERSION);
                assert_eq!(public_key, device.public_key());
                assert!(harmony_crypto::verify(public_key, &nonce, signature));
            }
            other => panic!("expected Auth, got {other:?}"),
        }
        match &update.outgoing[1] {
            Frame::IdentityChain { events } => {
                assert_eq!(events, &device.identity_chain());
            }
            other => panic!("expected IdentityChain, got {other:?}"),
        }

        // AuthOk alone does not complete the handshake.
        let update = conn.handle(Frame::AuthOk {
            user_id: 7,
            public_key: device.public_key().clone(),
        });
        assert!(update.events.is_empty());

        let update = conn.handle(Frame::IdentityState {
            root: device.public_key().clone(),
            authorized: vec![device.public_key().clone()],
        });
        match &update.events[..] {
            [ConnectionEvent::Connected { user_id, identity }] => {
                assert_eq!(*user_id, 7);
                assert_eq!(identity.root, *device.public_key());
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        assert!(conn.is_connected());
    }

    #[test]
    fn a_server_error_fails_the_handshake() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        let update = conn.handle(Frame::Error {
            request_id: None,
            message: "authentication failed".into(),
        });
        match &update.events[..] {
            [ConnectionEvent::Failed { message }] => {
                assert_eq!(message, "authentication failed");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn out_of_order_frames_fail() {
        let device = setup_device(b"a device secret");
        let mut conn = Connection::new(&device);
        // AuthOk before any challenge is out of order.
        let update = conn.handle(Frame::AuthOk {
            user_id: 7,
            public_key: device.public_key().clone(),
        });
        assert!(matches!(
            update.events[..],
            [ConnectionEvent::Failed { .. }]
        ));
    }
}
