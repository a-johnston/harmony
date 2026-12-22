//! The wire envelope: one `Frame` per WebSocket message, bincode-encoded.
//!
//! Each frame is a type tag (the enum variant) plus its payload; RPCs are
//! correlated by `request_id`. Direction is implicit in the variant. See
//! DESIGN.md -> Protocol.

use serde::{Deserialize, Serialize};

use crate::types::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    // ---- server -> client: auth handshake ----
    /// Sent on connect; the client signs this nonce with its device key.
    Challenge {
        nonce: Vec<u8>,
    },
    /// Auth result.
    AuthOk {
        user_id: UserId,
        public_key: DevicePublicKey,
    },
    AuthErr {
        message: String,
    },

    // ---- identity: device authorization history (M4) ----
    /// Client -> server: the device presents its identity history — its genesis
    /// and subsequent pairing / un-pair / root-transfer events. The server folds
    /// the presented events into the authorization state (see the
    /// `harmony-identity` kernel) and replies with [`Frame::IdentityState`].
    /// Presented on every connect (not only by new devices), so it also carries
    /// the device's current revocation state and lets the server reconcile
    /// divergent histories against the full graph it tracks.
    IdentityChain {
        events: Vec<IdentityEvent>,
    },
    /// Server -> client: the folded authorization state for the connecting
    /// device — the current root and the device keys the server associates with
    /// the user. The client renders only this server-confirmed state.
    IdentityState {
        root: DevicePublicKey,
        authorized: Vec<DevicePublicKey>,
    },
    /// Server -> client: the reconnect sync summary — the latest `position_seq`
    /// and this user's last-read seq for every visible channel. Sent right after
    /// `IdentityState` so a client can show unread indicators without fetching
    /// each channel's history (DESIGN.md -> Sync). Not a response to a request,
    /// so it carries no `request_id`.
    SyncSummary {
        channels: Vec<ChannelSummary>,
    },

    // ---- client -> server: RPC requests ----
    /// Prove possession of a device key and declare the wire protocol version.
    /// For a new device this registers the user (single-device identity in M1).
    /// The signature is over the nonce from the preceding `Challenge`; the version
    /// lets the server reject an incompatible peer before doing any work.
    Auth {
        version: u32,
        public_key: DevicePublicKey,
        signature: Vec<u8>,
    },
    // ---- client -> server: channel management ----
    /// List the channels the client can see. Visibility is open for now (no role
    /// gating until M5), so this returns every channel.
    ListChannels {
        request_id: RequestId,
    },
    /// Create a channel. Authorization gating lands with roles (M5); for now any
    /// connected user may create. `kind` is 'text' (voice/dm arrive later).
    CreateChannel {
        request_id: RequestId,
        kind: String,
        name: String,
    },

    /// Send a message; the server assigns position/revision seq and acks.
    Send {
        request_id: RequestId,
        channel_id: ChannelId,
        content: String,
    },
    /// Page history (folded content) ordered by `position_seq`. A
    /// `before_position` of 0 means "start from the latest and page backwards".
    History {
        request_id: RequestId,
        channel_id: ChannelId,
        before_position: PositionSeq,
        limit: u32,
    },
    /// Gap-fill: the messages changed (created/edited/deleted) since a revision.
    GapFill {
        request_id: RequestId,
        channel_id: ChannelId,
        after_revision: RevisionSeq,
    },
    /// Report reading up to a `position_seq` (server-owned last-read).
    ReportRead {
        request_id: RequestId,
        channel_id: ChannelId,
        position_seq: PositionSeq,
    },

    // ---- client -> server: voice channel membership ----
    /// Join a voice channel. Speak/membership gating is a stub until M5, so this
    /// currently succeeds for any channel id; the server records membership and
    /// broadcasts `Event::VoiceMemberJoined`. The joiner is confirmed by that
    /// broadcast (true state), not by a separate response; a failure is rejected
    /// with `Error{request_id}`.
    VoiceJoin {
        request_id: RequestId,
        channel_id: ChannelId,
    },
    /// Leave a voice channel; the server broadcasts `Event::VoiceMemberLeft`.
    VoiceLeave {
        request_id: RequestId,
        channel_id: ChannelId,
    },
    /// List the current members of a voice channel (read-only).
    VoiceMembers {
        request_id: RequestId,
        channel_id: ChannelId,
    },

    // ---- client -> server: WebRTC signaling ----
    /// WebRTC signaling (SDP/ICE) destined for a peer in a channel. The server
    /// stamps the sender's authenticated user id and relays to `target`; it
    /// never inspects the payload. Fire-and-forget: there is no ack, and a
    /// signal for a peer who is not connected is dropped.
    Signal {
        channel_id: ChannelId,
        target: UserId,
        payload: SignalPayload,
    },

    // ---- server -> client: RPC responses ----
    /// The channels the client can see, in response to `ListChannels`.
    ChannelsOk {
        request_id: RequestId,
        channels: Vec<ChannelInfo>,
    },
    /// The newly created channel, in response to `CreateChannel`.
    ChannelCreated {
        request_id: RequestId,
        channel: ChannelInfo,
    },
    SendOk {
        request_id: RequestId,
        message_id: MessageId,
        position_seq: PositionSeq,
        revision_seq: RevisionSeq,
    },
    HistoryOk {
        request_id: RequestId,
        messages: Vec<Message>,
    },
    GapFillOk {
        request_id: RequestId,
        changes: Vec<Change>,
        /// The channel's current revision, so the client can advance its cursor.
        latest_revision: RevisionSeq,
    },
    /// Ack for an RPC with no payload (e.g. `ReportRead`).
    Ack {
        request_id: RequestId,
    },
    /// The current members of a voice channel.
    VoiceMembersOk {
        request_id: RequestId,
        members: Vec<UserId>,
    },
    /// Error for an RPC, or a connection-level failure.
    Error {
        request_id: Option<RequestId>,
        message: String,
    },

    // ---- server -> client: relayed WebRTC signaling ----
    /// Signaling relayed from another peer. `from` is stamped by the server from
    /// the sender's authenticated identity, so a client cannot spoof it.
    SignalFrom {
        from: UserId,
        channel_id: ChannelId,
        payload: SignalPayload,
    },

    // ---- server -> client: event stream ----
    Event(Event),
}

/// Encode a frame to its wire bytes.
pub fn encode(frame: &Frame) -> Vec<u8> {
    bincode::serialize(frame).expect("serializing a Frame is infallible")
}

/// Decode a frame from its wire bytes.
pub fn decode(bytes: &[u8]) -> Result<Frame, bincode::Error> {
    bincode::deserialize(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_message() -> Message {
        Message {
            id: 1,
            channel_id: 2,
            author: 7,
            position_seq: 3,
            revision_seq: 4,
            content: "hello".into(),
            created_at: 1_000,
            edited_at: None,
        }
    }

    #[test]
    fn identity_frames_round_trip() {
        // A presented chain: a genesis, exercising the identity event enum over
        // the wire. (Structural round-trip only; signature validity is the
        // kernel's concern, verified in `harmony-identity`.)
        let genesis = IdentityEvent::Genesis {
            device_key: vec![1; 1312],
            transfer_commitment: vec![2; 32],
        };
        let chain = Frame::IdentityChain {
            events: vec![genesis],
        };
        assert_eq!(decode(&encode(&chain)).unwrap(), chain);

        let state = Frame::IdentityState {
            root: vec![1; 1312],
            authorized: vec![vec![1; 1312], vec![3; 1312]],
        };
        assert_eq!(decode(&encode(&state)).unwrap(), state);
    }

    #[test]
    fn event_frame_round_trips() {
        let frame = Frame::Event(Event::NewMessage(Box::new(sample_message())));
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn rpc_frame_round_trips() {
        let frame = Frame::Send {
            request_id: 1,
            channel_id: 2,
            content: "hi".into(),
        };
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn gapfill_frame_round_trips() {
        let frame = Frame::GapFillOk {
            request_id: 9,
            changes: vec![
                Change::Upserted(Box::new(sample_message())),
                Change::Deleted {
                    message_id: 5,
                    position_seq: 6,
                    revision_seq: 7,
                },
            ],
            latest_revision: 12,
        };
        let decoded = decode(&encode(&frame)).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn signaling_frames_round_trip() {
        // Client -> server signal, with each payload variant.
        for payload in [
            SignalPayload::Sdp {
                kind: SdpKind::Offer,
                sdp: "v=0\r\n...".into(),
            },
            SignalPayload::IceCandidate {
                candidate: "candidate:1 1 udp 233...".into(),
                sdp_mid: "0".into(),
                sdp_mline_index: 0,
            },
        ] {
            let frame = Frame::Signal {
                channel_id: 2,
                target: 3,
                payload: payload.clone(),
            };
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }

        // Server -> client relayed signal carries the server-stamped sender.
        let frame = Frame::SignalFrom {
            from: 7,
            channel_id: 2,
            payload: SignalPayload::Sdp {
                kind: SdpKind::Answer,
                sdp: "v=0\r\n...".into(),
            },
        };
        assert_eq!(decode(&encode(&frame)).unwrap(), frame);
    }

    #[test]
    fn voice_membership_frames_round_trip() {
        // Client -> server voice RPCs.
        for frame in [
            Frame::VoiceJoin {
                request_id: 1,
                channel_id: 2,
            },
            Frame::VoiceLeave {
                request_id: 3,
                channel_id: 2,
            },
            Frame::VoiceMembers {
                request_id: 4,
                channel_id: 2,
            },
        ] {
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }

        // Server -> client member list.
        let frame = Frame::VoiceMembersOk {
            request_id: 5,
            members: vec![7, 8, 9],
        };
        assert_eq!(decode(&encode(&frame)).unwrap(), frame);

        // Membership events ride the event stream.
        for event in [
            Event::VoiceMemberJoined {
                user_id: 7,
                channel_id: 2,
            },
            Event::VoiceMemberLeft {
                user_id: 7,
                channel_id: 2,
            },
        ] {
            let frame = Frame::Event(event);
            assert_eq!(decode(&encode(&frame)).unwrap(), frame);
        }
    }
}
