# Harmony — implementation plan

> **Superseded.** This file predates the build order actually taken and is
> kept for history only. Current direction and planned work live in
> [`docs/roadmap.md`](docs/roadmap.md); the architecture and per-system docs
> that describe what is actually built live in [`docs/`](docs/index.md).

Concrete v1 build sequencing derived from `DESIGN.md`. The design (identity model, trust model, protocol, data model) lives in `DESIGN.md`; this file is the order we build it in. Milestones are dependency-ordered, and each carries its own acceptance criteria and tests rather than deferring verification.

## Approved foundations

- **v1 scope:** the messaging foundation, plus E2EE DMs, roles, basic admin, and voice/video.
- **Workspace:** Cargo workspace splitting `server`, `client`, `protocol` (shared wire types + bincode envelope), and `crypto`/`identity` (device keys, pairing, E2EE).
- **Core crates:** tokio + tokio-tungstenite (WebSocket), sqlx (async SQLite behind the data-op interface), serde + bincode (envelope), ML-DSA via `ml-dsa` (device-key signatures), ML-KEM + a symmetric cipher (E2EE DMs), WebRTC (`webrtc`) for voice/video.
- **UI:** dioxus (desktop + web/WASM), sharing one codebase.

## Milestones

### M1 — Foundation: protocol, sync, messaging

The base everything else builds on — not a throwaway skeleton. Proves the core loop end-to-end.

- Workspace: `protocol`, `server`, `client`, crypto stub.
- Server: tokio + tokio-tungstenite WS, SQLite via sqlx, minimal schema (`devices`/`users`/`channels`/`messages`), device-keypair auth handshake, server-assigned `position_seq`, send-ack, history + `revision_seq` gap-fill, `last_read`.
- Client: dioxus, connect + auth, join channel, send/receive, render history.
- Single-device identity only (register a device key → user); no pairing yet.

*Accept:* two registered devices exchange messages in a channel with consistent ordering, history, and unread.

### M2 — Video / screen share (p2p WebRTC)

Tackle the core, risky tech first while the foundation is fresh, to validate latency/quality and the p2p WebRTC approach before committing to the rest. Video is the higher-bandwidth half, so it lands first.

- WebRTC p2p for webcam/screen sharing (relay fallback for hard-NAT peers); platform-capability gating (no iOS Safari screen capture); latency/quality options.
- Signaling over the protocol; view/speak gating stubbed here, wired up properly in M5.

*Accept:* high-bitrate screen/webcam share in a channel on supported platforms, at acceptable latency.

### M3 — Voice (p2p WebRTC)

Follow-up to video, on the same p2p WebRTC path. Voice channels stay small in practice, so a peer mesh's scaling limits and the host-uplink concern don't bind, and p2p avoids running an audio relay.

- p2p WebRTC voice; join/leave/speak; NAT traversal via STUN (TURN fallback for hard-NAT peers).
- Speak gating stubbed here, wired up in M5.
- Server-bridged voice stays the fallback to revisit if voice channels outgrow what a mesh handles.

*Accept:* users talk in a voice channel peer-to-peer at acceptable latency.

### M4 — Identity, pairing, multi-device

Complete the security model.

- QR/code pairing, mutual signed pairings; root-device tracking; raw `pairing_chain` + cached projection.
- Revocation/un-pair with root precedence; client pushes revocations on connect.
- Device secret (keychain-fallback unwrap + pairing/transfer auth); root-migration message.
- Cross-device `last_read` so every device agrees on unread.

*Accept:* add a second device via pairing; both see the same channels/messages/unread; un-pair and root migration work.

### M5 — Access control, channels, admin

Roles, channel types, permissions, invites, waiting room, admin, audit. Big, but agreed.

- Roles (linear position + permissions), `user_roles`, evaluation (accumulate, admin override, edit-below-highest).
- `channels` with type discriminator (text/voice/dm); server-wide + per-channel permission gating; channel CRUD; invites.
- Waiting room + per-user approval; single admin + moderator roles; admin page (password+OTP) + break-glass CLI (list/approve/promote).
- `events` audit log (chat mutations + non-chat) + moderation view; kick/ban/mute, message deletion, rate limits, reporting.
- Wire voice/video speak gating (from M2/M3) into the permission model.

*Accept:* admin creates roles/channels, assigns mods, approves the waitlist; moderation actions are permission-gated and logged.

### M6 — E2EE DMs

Private DMs the operator can't read.

- Keyserver (`dm_keys`), fetch/serve public keys; paired-device shared secret (from M4).
- Post-quantum, asymmetric-at-setup / symmetric-per-message: establish the DM's shared secret with **ML-KEM** (authenticated by the device's **ML-DSA** key), then encrypt text + attachments with a fast **symmetric cipher** (ChaCha20-Poly1305 / AES-GCM), optionally ratcheted for forward secrecy. Keeps per-message crypto cheap — asymmetric-per-message e2ee is what made past DMs slow.
- DM = direct channel (reuses sync/last-read); attachments as blobs.

*Accept:* DMs are ciphertext at rest, every recipient device decrypts, operator can't read content.

## Notes

- The concrete schema + bincode envelope land in M1 (minimal) and grow per milestone; portable SQL / no engine-specific types throughout.
- Each milestone carries its own tests: protocol round-trips, sync/`last_read` invariants, permission gating, E2EE round-trip.
- M2/M3 moving ahead of identity/multi-device means early voice/video is single-device and ungated; that's an accepted trade to validate the risky WebRTC path early.
- p2p voice brings back NAT traversal (STUN, TURN fallback) that a bridged relay would have sidestepped; acceptable since voice channels stay small.
- E2EE DMs (M6) depend on the pairing/shared secret (M4), so M4 stays ahead of M6.