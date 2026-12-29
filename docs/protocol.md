# Protocol

The wire contract between server and client: one long-lived WebSocket per
device connection, carrying a compact binary envelope. The contract lives in
the `protocol` crate; this doc describes its shape and the flows built on it.
The design rationale (why server-assigned ordering, why true state) is in
[DESIGN.md](../DESIGN.md) → Protocol and in [philosophy.md](philosophy.md).

## The envelope

One `Frame` per WebSocket message, bincode-encoded (`encode`/`decode` in
`protocol::envelope`). A frame is a type tag (the enum variant) plus its
payload; direction is implicit in the variant — some frames only ever travel
one way. RPCs are correlated by a `request_id` chosen by the client: the
request carries it, the response or error echoes it, and the client matches
them up. Push frames that are not responses (`SyncSummary`, `HandlesReceived`,
`TurnServers`, `Event`) carry no `request_id`.

**Versioning.** `PROTOCOL_VERSION` is a constant negotiated in the `Auth`
frame: the client presents the version it speaks, and the server rejects a
mismatch before doing any work rather than guessing at an incompatible
envelope. The version is bumped whenever the `Frame` layout changes in a way
an older peer could misread. (A per-message migration wrapper is deferred;
the handshake check is the mechanism.)

## The handshake

On connect, in order:

1. **Server → client:** `Challenge { nonce }`.
2. **Client → server:** `Auth { version, public_key, signature }` — the
   client signs the nonce with its device key (ML-DSA-44) and declares the
   protocol version. This proves possession of the device key; it does *not*
   register the user.
3. **Client → server:** `IdentityChain { events }` — the device presents its
   full authorization history (genesis plus pairing / un-pair / root-transfer
   events), on *every* connect: it is how a device propagates its current
   revocation state, and it lets the server reconcile divergent histories
   against the full graph it tracks ([identity.md](identity.md)).
4. **Resolution.** The server folds the presented chain and resolves the user
   from it. A **known** identity resolves straight through to `AuthOk`. An
   **unknown** one is *not* created implicitly: the server sends
   **`IdentityUnknown`** and the client decides —
   - **`DiscoverIdentities { claims }`** (client → server): the device's
     *other* identity chains. The server folds each claim, checks the
     connecting device is authorized in it, that its root is already a user
     here, and that no un-pair of the device is recorded, then replies
     **`DiscoveryResult { known }`** — the roots of the identities the server
     knows and that remain validly paired. Roots only; a known member's chain
     or state is never sent to the joiner.
   - **`RegisterIdentity`** (client → server): explicit consent to register
     the presented identity as a new user here; the server resolves it and
     proceeds to `AuthOk`.
   - **`IdentityChain { events }`** (client → server): re-present a different
     chain, resolved in place of the unknown one. Closing the connection ends
     the negotiation.
5. **Server → client:** `AuthOk { user_id, public_key }` — once the identity
   is resolved (known, or registered by explicit consent); `AuthErr` only for
   a failed auth or a rejected chain.
6. **Server → client:** `IdentityState { root, authorized }` — the folded
   authorization state. The client renders only this server-confirmed
   identity.
7. **Server → client:** `SyncSummary { channels }` — latest `position_seq`
   and this user's last-read seq for every visible channel, so unread
   indicators work without fetching history.
8. **Server → client:** `HandlesReceived { handles }` — every user's display
   handle on this server (users without one are omitted), so clients can
   render names immediately.

Steps 6–8 are pushed unconditionally after `AuthOk`; a client's strict frame
ordering expectation is part of the handshake contract. The negotiation in
step 4 makes joining a deliberate act: a device never becomes a user of a
server without an explicit `RegisterIdentity`, and a device the server does
not know but whose *other* identities it does get told so, so the user can
join as one of those instead of minting a fresh identity
([identity.md](identity.md) → Joining a server that does not know you).

When the deployment configures TURN relays, the server also pushes
`TurnServers { servers }` right after `HandlesReceived` — each entry a relay
url with an optional username/credential — so voice/video ICE can relay
hard-NAT peers ([voice-and-video.md](voice-and-video.md)). The push is
conditional: no relay configured means no frame, and clients stay STUN-only.

## Frame families

**Client → server requests** (each carries a `request_id`):

- *Profile:* `SetHandle`.
- *Channels:* `ListChannels`, `CreateChannel` (gated by `MANAGE_CHANNELS`).
- *Messaging:* `Send`, `History`, `GapFill`, `ReportRead`, `DeleteMessage`.
- *DM keyserver:* `PublishDmKey` (with the owner's ML-DSA signature over the
  key; the server stores it but does not verify the signature — trusted
  keyserver), `FetchDmKey`, `OpenDm`.
- *Identity:* `IdentityEvent` — pushes a signed identity event (currently
  unpair only) so a revocation takes effect immediately instead of waiting
  for the unpaired device's next connect ([identity.md](identity.md)).
- *Administration:* `ListRoles`, `GrantRole`, `RevokeRole`, `CreateInvite`,
  `ListInvites`, `RevokeInvite`, `ListPendingUsers`, `ApproveUser`,
  `RejectUser`, `SetWaitingRoom`, `RedeemInvite`, `KickUser`, `BanUser`,
  `UnbanUser`, `ListBans`, `MuteUser`, `UnmuteUser`, `ReportUser`,
  `ListAuditEvents`.
- *Voice:* `VoiceJoin`, `VoiceLeave`, `VoiceMembers`.
- *Signaling:* `Signal` (SDP/ICE for a peer — see [voice-and-video.md](voice-and-video.md)).

**Server → client responses:** the matching `*Ok` / `*Received` / `*Created`
frames (`ChannelsOk`, `SendOk`, `HistoryOk`, `GapFillOk`, `Ack`,
`VoiceMembersOk`, `RolesOk`, `InviteCreated`, `InvitesOk`, `PendingUsersOk`,
`AuditEventsOk`, `BansOk`, `DmKeyReceived`, `DmChannel`, …), plus:

- `Error { request_id, message }` — the correlated failure path (true state).
- `SignalFrom { from, channel_id, payload }` — targeted WebRTC signaling
  from another peer.
- `Event(Event)` — the event stream (below), passed through from the server's
  broadcast.

## The event stream

Server → client pushes. Public events are fanned out from the server's
broadcast channel to every subscriber; dm events are routed **only to the two
participants** of the dm channel they concern (see [server.md](server.md) for
who receives what):

- `NewMessage(Message)` / `Edited(Message)` / `Deleted { message_id,
  position_seq, revision_seq }` — message state changes. Deletes are
  tombstones so gap-fill can replay them. In a dm channel, `NewMessage` and
  `Deleted` reach only the pair.
- `VoiceMemberJoined { user_id, channel_id }` / `VoiceMemberLeft { user_id,
  channel_id }` — voice membership. The *broadcast*, not the join request, is
  what tells clients (including the joiner) the membership is real.
- `HandleChanged { user_id, handle }` — a display handle changed; clients
  re-render names for that user.
- `DmChannelOpened { channel_id, peer }` — a dm channel involving this user
  was opened, by them or by their peer. Routed only to the two participants;
  the recipient surfaces the channel live (`peer` is the other participant).

Public events (text/voice messages, handles, voice membership) reach every
subscriber: access control happens at the RPC level (a send to a channel you
cannot access is rejected), and none of them carry secret content. Dm events
are the exception — they travel a targeted path so neither a dm's metadata
(channel, author, sequence numbers) nor its very existence reaches a
non-participant.

## Types

The shared types live in `protocol::types`:

- Ids: `UserId`, `ChannelId`, `MessageId`, `RequestId`, `RoleId` (all `u64`,
  server-assigned). Sequence numbers: `PositionSeq` (per-channel, set at
  creation, never changes — the message's chronological slot) and
  `RevisionSeq` (per-channel, bumped on every create/edit/delete — the
  gap-fill change marker).
- `Message { id, channel_id, author, position_seq, revision_seq, content,
  created_at, edited_at }` — current (folded) state; `content` is plaintext
  for channel messages and ciphertext for DM messages.
- `ChannelKind { Text, Voice, Dm }` and `ChannelInfo { id, kind, name, peer }`
  — `peer` is the other participant for a `Dm` channel, which the front end
  needs to address it; `None` for other kinds.
- `ChannelSummary { channel_id, latest_position, last_read }` — the reconnect
  sync state.
- `Change` — a gap-fill row: `Upserted(Message)` (created or edited; carries
  current state) or `Deleted { message_id, position_seq, revision_seq }`
  (tombstone).
- `UserHandle { user_id, handle }`.
- `RoleInfo`, `InviteInfo`, `PendingUser`, `AuditEvent`, `BanInfo` —
  administration shapes ([server.md](server.md)).
- `SdpKind { Offer, Answer }` and `SignalPayload { Sdp { kind, sdp },
  IceCandidate { candidate, sdp_mid, sdp_mline_index } }` — WebRTC signaling,
  treated as opaque by the server.
- Device-identity types (`DevicePublicKey`, `EventHash`, `IdentityEvent`,
  `TransferCommitment`) are defined in `identity` and re-exported here so the
  wire contract has a single import point.

## Ordering and sync

The server is authoritative for ordering; clients never assign ids. Two
sequence numbers carry the sync model (details in
[messaging.md](messaging.md)):

- **History** pages return folded message content ordered by `position_seq`
  (`position_seq < N, limit K`).
- **Gap-fill** returns `Change`s whose `revision_seq` is past the client's
  cursor. The client applies each to its local view keyed by message id;
  applying changed *state* by id is idempotent and order-independent, so
  there is nothing to reconcile.
- **Last-read** is stored server-side per user per channel; clients ACK reads
  as the user views them, so unread state converges promptly and every device
  agrees. On reconnect the `SyncSummary` provides the latest and last-read
  seqs; the client hydrates history lazily when a channel is selected.

## True state

The convention that ties the protocol together: **the server is the single
source of truth, and clients never assume a request succeeded.** Every
state-mutating frame is a request the server validates. On success the server
acks the requester and broadcasts the canonical state; on failure it returns
`Error` correlated by the same `request_id`, and the client reverts its
pending change. The reject is one common path most actions share — undo the
pending change, surface the reason — with per-action customization: a failed
message stays visible and marked failed rather than vanishing, while a failed
voice join drops its spinner and shows why. Read-only requests (history,
gap-fill) simply return data or an error.