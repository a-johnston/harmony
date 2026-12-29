# Client stack

The client side of the wire: the pure connection core, the transports that
carry frames, the pool that keeps every joined server connected, and the
persistence that survives a restart. The isolation rules this structure
enforces are in [architecture.md](architecture.md); this doc describes the
pieces.

## The pure core: `client-lib`

`client-lib` holds the frontend-agnostic, security-bearing client logic. It
is deliberately pure — no UI framework, no I/O, no async runtime — so the
logic can be analyzed and tested in isolation. A front end is a thin layer
over it: it collects the device secret, surfaces confirmations, moves protocol
blobs between devices, and renders results. **Nothing security-bearing lives
in the front end.**

**The `Connection` state machine.** `Connection::new(&device)` produces a
synchronous, I/O-free state machine. Its contract:

- `handle(frame) -> ConnectionUpdate` — feed it one inbound frame; it returns
  the `outgoing` frames to send back (acks, correlated requests) and the
  `events` for the front end.
- Request builders mint the correlated frames: `list_channels`,
  `create_channel`, `set_handle`, `publish_dm_key`, `fetch_dm_key`, `open_dm`,
  `send_message`, `send_dm`, `fetch_history`, `gap_fill`, `report_read`,
  `voice_join`, `voice_leave`, `voice_members`, `signal`.
- Negotiation steps, gated on the identity-unknown state: `register_identity`,
  `discover_identities(claims)`, and `present(chain)` — the client's answers to
  a server's `IdentityUnknown`
  ([identity.md](identity.md) → Joining a server that does not know you).
- `is_connected`, `user_id`, `identity` expose the confirmed state.

`ConnectionEvent` is what the front end reacts to: `Connected` (handshake
done, identity confirmed), `IdentityUnknown` (the server does not recognise the
presented identity and will not create one unasked), `DiscoveryResult` (the
roots of the device's other identities the server does know), `Failed`, the RPC
acknowledgements correlated by
request id (`SendAcknowledged`, `HistoryReceived`, `GapFillReceived`,
`ReadAcknowledged`, `VoiceMembersReceived`, `ChannelsReceived`,
`ChannelCreated`, `DmKeyReceived`, `DmChannelOpened`), `RequestFailed`, and
the pushes (`NewMessage`, `Edited`, `Deleted`, `SyncSummary`, `HandlesReceived`,
`HandleChanged`, voice membership, `SignalReceived`, `DmChannelDiscovered`). DM messages arrive
**decrypted**: the connection tracks DM channels, recovers key agreements from
history, and decrypts with the cached agreements
([messaging.md](messaging.md) → Direct messages).

**Device and pairing.** `setup_device` generates the device key, derives the
transfer key from the secret, and emits the genesis
([identity.md](identity.md)). `PairingSession` runs the out-of-band pairing
exchange (offer / accept / confirm blobs); the offer and accept each carry the
sender's full identity chain, so both sides verify the peer's history and
assemble the merged one — base chain first, then the joiner's, then the
co-signed pairing, in the order the fold accepts. The paired device adopts that
merged chain as what it presents, so it connects as the user it joined.
`Device` serializes to bytes and to recovery blobs (`crypto::secret_box`).

## Transports: `client-net`

`client-net` supplies the other half — a real WebSocket — bundled into a
client a thin front-end shell can drive without ever touching a frame or a
socket. The `Connection` core stays synchronous and I/O-free, so the same
design drives both targets; only the socket plumbing differs:

- **Desktop** (`desktop` feature): `DesktopConnection` over tokio +
  tokio-tungstenite, for native apps.
- **Web** (`wasm` feature): `WebConnection` over the browser WebSocket. It
  also exposes a `SignalHandle` — a cloneable handle the voice/video mesh uses to
  push signaling through the connection's command channel
  ([voice-and-video.md](voice-and-video.md)).

Both transports own their socket's read/write tasks, feed inbound frames to
`Connection::handle`, and write the `outgoing` frames; they surface
`ConnectionEvent`s to whoever drives them. A connection resolves to either a
confirmed identity or an unknown one (`is_identity_unknown`), and the
negotiation is driven over the connection's command channel —
`register_identity` / `discover_identities` / `present` await the server's
outcome, so the front end never touches a frame.

## The pool: `ServerPool`

A user may join several servers; one device is one unrelated user per server.
`ServerPool` keeps an always-on connection to every joined server and merges
their event streams into one, so the front end sees a single stream tagged by
server. It exists per target (the desktop and wasm twins share the public
API):

- `connect_all(registry, device)` — connect to every server in the registry.
- `connect_one(&JoinedServer, &Device)` — join a server *while the pool is
  running* (the join-server flow), without disturbing existing connections. A
  server that does not know the device's identity resolves to an unknown state
  (no user id, no DM-key publish) for the join prompt to decide.
- `next_event()` — the merged event stream: `(ServerEntryId, ConnectionEvent)`.
- `conn` / `conn_mut` / `user_id` / `server_ids` — access to individual
  connections and their confirmed identities.
- `remove_server` — drop a server's connection and its TURN state, ending its
  event-forwarding task; used when a join is abandoned.
- Voice session management (`start_voice`, `stop_voice`,
  `voice_member_joined`, `voice_member_left`, `route_voice_signal`) — real
  on wasm, no-op stubs on desktop, where `start_voice` reports that voice is
  web-only for now ([voice-and-video.md](voice-and-video.md)).

The pool also publishes the device's DM key after connecting — skipped while
the identity is unknown, since there is no user to bind it to yet — so DMs work
with zero front-end involvement.

## Persistence

- **Identity vault** (`store.rs`): a file under `~/.harmony/` on desktop, or
  `localStorage` on web (base64-encoded — localStorage is string-keyed). It
  holds every identity the device hosts and which one is presented. A reload
  reuses the stored vault, so a user does not mint a new identity on every
  refresh. `load_or_create_vault` bridges setup, reuse, and migration from
  the legacy single-device store — but the first mint is gated: a brand-new
  device reaches the setup screen and the pool withholds starting until the
  user confirms, so the vault is never created silently
  ([ui.md](ui.md) → Setup screen).
- **Server registry** (`registry.rs`): the client-side list of joined
  servers — each entry an id (handed out in join order), a name, and an
  address. Persisted alongside the device.
- **Settings** (`settings.rs`): user-configurable app preferences — for now
  the colour theme — persisted the same way as the device and registry. A
  corrupt or unreadable blob falls back to defaults rather than bricking the
  launch, since settings are non-critical.
- **Recovery blobs** (`crypto::secret_box`): the portable, optionally
  passphrase-sealed export of the whole vault for restoring it elsewhere
  ([identity.md](identity.md) → Where it lives). Import saves the vault;
  the app then re-identifies live, rebuilding every connection with the new
  identities.
- **Pairing blobs** (native only): the file-based pairing exchange needs a
  filesystem, so it is native-only.

## How the front end uses it

The dioxus app drives the pool through a command channel: user intents become
pool operations (`JoinVoice`, `LeaveVoice`, `Send`, …), and the pool's merged
event stream is folded into UI state by an async `route_event`
([ui.md](ui.md)). The front end never sees a frame, a key, or ciphertext —
it renders events and issues intents.