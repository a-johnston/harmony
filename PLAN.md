# Harmony — implementation plan

Concrete v1 build sequencing derived from `DESIGN.md`. The design (identity model, trust model, protocol, data model) lives in `DESIGN.md`; this file is the order we build it in. Milestones are dependency-ordered, and each carries its own acceptance criteria and tests rather than deferring verification.

## Approved foundations

- **v1 scope:** the messaging foundation, plus E2EE DMs, roles, basic admin, and voice/video.
- **Workspace:** Cargo workspace splitting `server`, `client`, `protocol` (shared wire types + bincode envelope), and `crypto`/`identity` (device keys, pairing, E2EE).
- **Core crates:** tokio + tokio-tungstenite (WebSocket), sqlx (async SQLite behind the data-op interface), serde + bincode (envelope), ed25519 (device keys), libsodium/ring (E2EE DM asymmetry), WebRTC (`webrtc`) for voice/video.
- **UI:** dioxus (desktop + web/WASM), sharing one codebase.

## Milestones

### M1 — Foundation: protocol, sync, messaging

The base everything else builds on — not a throwaway skeleton. Proves the core loop end-to-end.

- Workspace: `protocol`, `server`, `client`, crypto stub.
- Server: tokio + tokio-tungstenite WS, SQLite via sqlx, minimal schema (`devices`/`users`/`channels`/`messages`), device-keypair auth handshake, server-assigned `position_seq`, send-ack, history + `revision_seq` gap-fill, `last_read`.
- Client: dioxus, connect + auth, join channel, send/receive, render history.
- Single-device identity only (register a device key → user); no pairing yet.

*Accept:* two registered devices exchange messages in a channel with consistent ordering, history, and unread.

### M2 — Voice + video (WebRTC)

Tackle the core, risky tech early while the foundation is fresh, to validate latency/quality and the WebRTC approach before committing to the rest.

- Voice: server-bridged audio relay; WebRTC signaling over the protocol; voice join/leave/speak.
- Video/screen: WebRTC p2p (relay fallback); platform-capability gating (no iOS Safari screen capture); latency/quality options.
- Permission gating (speak) stubbed here, wired up properly in M4.

*Accept:* users talk in a voice channel via the server bridge at acceptable latency; high-bitrate screen/webcam share on supported platforms.

This is the biggest and riskiest milestone. If it's too large, split into voice (server-bridged, simpler) then video (p2p).

### M3 — Identity, pairing, multi-device

Complete the security model.

- QR/code pairing, mutual signed pairings; root-device tracking; raw `pairing_chain` + cached projection.
- Revocation/un-pair with root precedence; client pushes revocations on connect.
- Device secret (keychain-fallback unwrap + pairing/transfer auth); root-migration message.
- Cross-device `last_read` so every device agrees on unread.

*Accept:* add a second device via pairing; both see the same channels/messages/unread; un-pair and root migration work.

### M4 — Access control, channels, admin

Roles, channel types, permissions, invites, waiting room, admin, audit. Big, but agreed.

- Roles (linear position + permissions), `user_roles`, evaluation (accumulate, admin override, edit-below-highest).
- `channels` with type discriminator (text/voice/dm); server-wide + per-channel permission gating; channel CRUD; invites.
- Waiting room + per-user approval; single admin + moderator roles; admin page (password+OTP) + break-glass CLI (list/approve/promote).
- `events` audit log (chat mutations + non-chat) + moderation view; kick/ban/mute, message deletion, rate limits, reporting.
- Wire voice/video speak gating (from M2) into the permission model.

*Accept:* admin creates roles/channels, assigns mods, approves the waitlist; moderation actions are permission-gated and logged.

### M5 — E2EE DMs

Private DMs the operator can't read.

- Keyserver (`dm_keys`), fetch/serve public keys; paired-device shared secret (from M3).
- Encrypt DM text + attachments to the recipient; blob storage; DM = direct channel (reuses sync/last-read).

*Accept:* DMs are ciphertext at rest, every recipient device decrypts, operator can't read content.

## Notes

- The concrete schema + bincode envelope land in M1 (minimal) and grow per milestone; portable SQL / no engine-specific types throughout.
- Each milestone carries its own tests: protocol round-trips, sync/`last_read` invariants, permission gating, E2EE round-trip.
- M2 moving ahead of identity/multi-device means early voice/video is single-device and ungated; that's an accepted trade to validate the risky WebRTC path early.
- E2EE DMs (M5) depend on the pairing/shared secret (M3), so M3 stays ahead of M5.