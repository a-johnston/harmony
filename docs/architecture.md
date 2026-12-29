# Architecture

The shape of the codebase: what each crate owns, the rules that keep the
security-bearing parts isolated, and how a message travels from one device to
another.

## Crates

The workspace is a Cargo workspace of ten crates, split by *kind of concern*
rather than by layer of a typical app:

| Crate | Role | Kind |
|---|---|---|
| `protocol` | The wire contract: the `Frame` envelope (bincode), core types (`UserId`, `Message`, `ChannelInfo`, `Event`, `SignalPayload`), and the protocol version. Shared by server and client. | pure |
| `crypto` | Device signing keys (ML-DSA-44), DM key establishment (ML-KEM-768) and content encryption (ChaCha20-Poly1305), the transfer-key KDF (Argon2id), and the recovery-blob sealed box. | pure |
| `identity` | The authorization kernel: the hash-chained event model (genesis, pairing, un-pair, root transfer) and the fold that answers "which devices belong to this user". | pure |
| `permissions` | The role permission bit mask and its rules (accumulation, admin override, edit-below-highest). | pure |
| `server` | The single-binary server: accept loop, per-connection protocol handling, the SQLite data layer, the key-server silo, permissions enforcement, and the event broadcast. | IO / async |
| `client-lib` | The frontend-agnostic client core: the pure `Connection` state machine, device setup, the pairing exchange, and DM sealing/opening. | pure |
| `client-net` | The client's other half: real WebSocket transports (desktop and browser), the always-on `ServerPool`, device/server-registry persistence, and the browser WebRTC voice/video mesh. | IO / async |
| `app` | The dioxus front end, shared between desktop and web. | UI |
| `media` | A dormant proof-of-concept that validated the p2p WebRTC approach with `webrtc-rs` on native targets. Not referenced by production code; the live voice path is the browser-native mesh in `client-net` (see [voice-and-video.md](voice-and-video.md)). | test/PoC |
| `testing` | Test-only infrastructure: a WebSocket client that performs the auth handshake (`ws`), and WebRTC peer-setup helpers (`webrtc`) for the media PoC. Nothing in the production graph links it. | test |

## Dependency direction

Which crate depends on which (no cycles; the pure crates sit at the bottom):

- `crypto`, `permissions` — no internal dependencies.
- `identity` → `crypto`
- `protocol` → `identity`
- `client-lib` → `identity`, `crypto`, `protocol`
- `client-net` → `client-lib`, `protocol`
- `app` → `client-net`, `client-lib`, `protocol`
- `server` → `protocol`, `identity`, `crypto`, `permissions`
- `testing` (test-only) → `crypto`, `protocol`, `server`
- `media` (PoC) → `testing`

The rules that matter:

- **`crypto`, `identity`, `permissions`, `protocol`, and `client-lib` are
  pure.** No I/O, no async runtime, no UI framework, no database driver. The
  security-critical logic — the identity fold, key derivation, permission
  checks, the client connection state machine — lives here so it can be
  analyzed and tested in isolation. This is the project's isolation rule, and
  it is structural, not conventional: these crates' dependency lists contain
  no runtime crates.
- **`client-lib` never touches a socket.** Its `Connection` is a synchronous
  state machine: feed it a `Frame`, it returns the frames to send and the
  events for the front end. `client-net` supplies the actual sockets, so the
  same pure core drives a native tokio WebSocket and a browser WebSocket.
- **The front end never touches the wire.** `app` depends on `client-net` and
  `client-lib`, but UI code never constructs a `Frame`, holds a key, or sees
  ciphertext. It renders events and issues intents ([ui.md](ui.md)).
- **The server owns ordering.** Sequence numbers (`position_seq`,
  `revision_seq`) and ids are assigned server-side; client crates carry them
  but never mint them.

## Targets and features

One codebase, two delivery targets, chosen by Cargo features:

- **Desktop** (`desktop` feature, default for `client-net`/`app`): native
  binary, tokio + tokio-tungstenite WebSocket, device files under
  `~/.harmony/`.
- **Web** (`web` feature): compiled to wasm32-unknown-unknown, served by
  trunk, browser WebSocket, device in `localStorage`. The browser also
  provides WebRTC natively, which is why the voice/video mesh is browser-native
  ([voice-and-video.md](voice-and-video.md)); desktop voice is not implemented yet.

The platform split is confined to `client-net` (two transport modules behind
the same public API) and `app` (a small `platform` module and two `start_pool`
variants). Everything below those lines is target-agnostic.

## How data flows

### Server side

1. `serve` accepts a TCP connection and spawns `handle_socket` per socket.
2. The handshake proves device-key possession (challenge → signature), folds
   the presented identity chain against stored history, resolves the device
   to a user, and pushes the initial state: `AuthOk`, `IdentityState`,
   `SyncSummary`, `HandlesReceived`, and — when a relay is configured —
   `TurnServers` ([protocol.md](protocol.md)).
3. The dispatch loop serves RPCs: each is permission-gated, executed against
   SQLite (`db`), and acked to the requester with its `request_id`. State
   mutations are then delivered: public events fan out to every subscriber
   through the `events` broadcast channel, while dm events route only to the
   participants through the `DmRouter` registry ([server.md](server.md)).
4. Targeted frames travel per-user registries rather than the broadcast: the
   `Signals` registry routes SDP/ICE frames only to the addressed peer's
   connections (signaling reveals network topology —
   [voice-and-video.md](voice-and-video.md)), and the `DmRouter` registry
   routes dm events and dm discovery only to a dm channel's participants (a
   dm's metadata should not reach non-participants —
   [messaging.md](messaging.md)).

### Client side

1. A transport (`client-net`) owns the WebSocket and feeds inbound frames to
   the pure `Connection` (`client-lib`).
2. `Connection::handle(frame)` returns a `ConnectionUpdate`: the frames to
   send outbound (acks, requests) and the `ConnectionEvent`s for the front
   end (messages, sync data, DM content once decrypted, errors).
3. The `ServerPool` (`client-net`) runs one connection per joined server and
   merges their event streams into one, so the front end sees a single
   stream tagged by server.
4. The dioxus app folds events into its `AppState` signal and renders; user
   intents come back as `UiCommand`s that map onto pool operations
   ([ui.md](ui.md)).

### A message, end to end

Text channel: the sender's UI issues *send* → `Connection` mints a `Send`
frame with a fresh `request_id` → transport writes it → server validates
(permissions, membership, mute, rate limit), assigns `position_seq`/
`revision_seq`, stores it, acks `SendOk` to the sender, and broadcasts
`Event::NewMessage` to every connection → each client's `Connection` folds
the event into its view → the pool tags it with the server → the app renders
it. A rejected send comes back as `Frame::Error` with the same `request_id`;
the client keeps the pending message visible and shows the reason (true
state).

DM: largely the same path, except the content is sealed before it leaves the
sender's device (ML-KEM encapsulation to the recipient's published DM key,
authenticated by the device's ML-DSA key, then ChaCha20-Poly1305), and the
event is delivered only to the two participants rather than broadcast. The
recipient's `Connection` opens it on arrival using the cached receive
agreement. The sender cannot re-derive the encapsulated secret, so the first
send also wraps the shared secret to the sender's own DM key (a hidden
`SelfAgreement` message); the sender's devices recover it and open their own
echo under that *send* agreement ([messaging.md](messaging.md)).

## Testing strategy

- Pure crates are unit-tested in place (the fold, crypto round-trips,
  permission rules, the connection state machine fed synthetic frames).
- The server carries integration tests that boot a real `serve` loop on an
  ephemeral port against a temp SQLite database, driven by the `testing`
  crate's handshake WebSocket client.
- End-to-end tests wire two `testing` clients through a live server and
  assert the true-state flows (send/ack/broadcast, DM round-trips, voice
  membership).
- The UI is verified in a real browser (Firefox via playwright) against the
  live server and the trunk-served wasm build; the voice path is verified
  with fake media devices so capture/playback are exercised without hardware.