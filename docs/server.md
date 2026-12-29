# Server

The Harmony server: a single binary, an embedded SQLite database, and one
WebSocket connection per device. The wire contract it speaks is in
[protocol.md](protocol.md); this doc describes its structure and behavior.

## Shape

One process (`server/src/main.rs`) configured by environment variables —
`HARMONY_ADDR` (listen address), `HARMONY_DB` (SQLite URL), and optionally
`HARMONY_TURN_URL` with `HARMONY_TURN_SECRET` (plus `HARMONY_TURN_TTL`) for
a credentialed relay whose credentials the server mints per session — that
binds a TCP listener and runs the accept loop. Each accepted socket is handed
to `handle_socket`, which owns that connection for its lifetime.

The shared state is an `AppState`:

- **`db`** — the SQLite data layer (a connection pool behind a thin data-op
  interface).
- **`events`** — the broadcast channel that pushes `Event`s to every
  subscribed connection.
- **`signals`** — the `Signals` registry that relays *targeted* WebRTC
  signaling (below).
- **`voice`** — the `VoiceChannels` registry tracking who is in which voice
  channel.
- **`turn_provider`** — an optional `TurnProvider` that mints a fresh
  per-session TURN credential for each connection (the coturn implementation
  uses `use-auth-secret`), pushed to the client right after auth so
  voice/video ICE can relay hard-NAT peers; absent when no relay is
  configured.

The accept loop spawns a task per socket; there is no shared per-connection
state outside `AppState` and the connection's own dispatch context.

## The connection lifecycle

`handle_socket` runs the handshake, then a dispatch loop:

1. **Handshake.** The server sends `Challenge { nonce }`, receives `Auth`
   (version + device public key + signature over the nonce), verifies the
   signature, and folds the device's presented identity chain against the
   history it stores (the key-server silo, below) to resolve the user. A
   known identity resolves straight through; an unknown one is *not* created
   implicitly — the server reports it and negotiates (register / discover /
   re-present) with the client before replying `AuthOk`. It then pushes the
   initial state: `IdentityState`, `SyncSummary`, `HandlesReceived` — and,
   when a relay is configured, `TurnServers`
   ([protocol.md](protocol.md) → The handshake).
2. **Dispatch loop.** A `select` over three sources: inbound WebSocket frames
   (RPCs), the broadcast channel (events to fan out to this client), and the
   connection's signal channel (targeted SDP/ICE for this user).

Every RPC is gated **per frame**: the effective permission mask is computed
from the user's roles, the `ADMIN` permission overrides all checks, and
actions that require it are refused otherwise. This is deliberate — gating at
the frame level means a permission change takes effect on the next frame, not
at the next reconnect.

## Messaging path

`Send` is gated in order: the `SEND_MESSAGES` permission, channel access (a
DM channel is participants-only; text/voice are open to all), the mute check,
and a per-connection rate limit. On success the server stores the message
(assigning `position_seq`/`revision_seq`) and acks `SendOk` to the requester.
`Event::NewMessage` is then delivered: for a text or voice channel it is
broadcast to **every** subscriber; for a dm channel it is routed only to the
two participants (below). Either way the sender's own connection receives it
too and dedupes by message id. A failed send is rejected, not fatal: the
client keeps its pending message and shows the reason
([protocol.md](protocol.md) → True state).

Mutes are checked per send frame, so lifting a mute takes effect at once.

**Public events are broadcast; dm events are targeted.** Public events (text/
voice messages, handles, voice membership) fan out from a broadcast channel to
every subscriber — access control lives at the RPC level, and none of them
carry secret content. Dm events take a targeted path instead: the `DmRouter`
registry maps each user to every live connection (a user's devices should all
see their dms), and dm message events plus the `DmChannelOpened` discovery
push route only to the two participants of a dm channel. That keeps a dm's
metadata — and its very existence — away from non-participants.

## Voice membership

Voice join is gated by the `CONNECT` permission and the mute state. The
`VoiceChannels` registry tracks membership in memory; joining broadcasts
`VoiceMemberJoined` and leaving (voluntary or by disconnect) broadcasts
`VoiceMemberLeft`. **The membership broadcast is the true state** — a client
renders a member only when the broadcast arrives, never on the strength of
its own join request ([protocol.md](protocol.md) → The event stream).

The server relays but never inspects WebRTC signaling: `Signal` frames are
routed through the `Signals` registry **only to the addressed peer's
connections**, because SDP/ICE reveal peers' network topology. Each
authenticated socket registers a one-way channel there, and a signal is
pushed down each of a user's channels to the connection task that owns it,
which forwards it to the WebSocket. A user may have several live connections
at once (their devices), so registering adds a channel rather than superseding
the others; a channel is removed when its connection ends or the user is
kicked. Each channel is bounded (256); if one is ever hit, signals are dropped
for it rather than blocking the sender — the WebRTC layer's own timeouts and
retries recover a lost signal.

## The key-server silo

`keyserver.rs` owns device identity, pairing chains, and the authorization
decisions, kept deliberately apart from the messaging data layer: a device's
public key, its pairing chain, its transfer-key commitment, and the checks
that authorize a device are the key server's job, not the messaging server's.
Operating on the shared SQLite pool from here is the seam to cut when the key
server is broken out into its own service.

The fold/validation itself lives in the pure `identity` crate; this module is
the storage + projection layer wrapped around it: `pairing_chain` stores the
raw append-only event log (content-addressed, deduplicated per user by
`event_hash` — a genesis shared between identities lives in each of their
histories — immutable blobs with a format version), and
`users.root_device_key` / `devices.user_id` cache the folded projections so
validation does not re-fold on every connect ([identity.md](identity.md)).

**Resolution and registration are explicit.** `resolve_identity` folds the
presented chain and resolves the user from it; it never creates one. An
unknown presented identity is reported (`IdentityUnknown`), and
`register_identity` creates the user only on the client's explicit consent —
idempotently, so two devices presenting the same identity resolve to the same
user whichever registration arrives first (a `UNIQUE` index on
`users.root_device_key` plus insert-or-relook-up makes the race harmless).
`discover` answers the negotiation's claim step: for each of a device's other
identity chains it folds the claim, checks the connecting device is authorized
in it, that the claim's root is already a user here, and that no un-pair of
the device is recorded, and returns the roots of those that pass — never a
known member's chain or state
([identity.md](identity.md) → Joining a server that does not know you).

## Permissions and administration

The `permissions` crate defines the bit mask and its rules; the server applies
them:

- Permissions accumulate across a user's roles; the **`ADMIN` permission
  overrides all checks**.
- A user who can modify role permissions can only modify roles **strictly
  below** their highest role (never their own or the admin's).
- Server-wide gates: sending DMs, creating/invalidating invites, uploading,
  creating/modifying/removing channels, kicking/banning/muting, modifying
  role permissions.
- Per-channel gates: channel visibility, sending/reading in text channels,
  joining/speaking in voice channels.

Administration surfaces in the protocol: role management (`GrantRole`,
`RevokeRole`), invites (`CreateInvite`, `RevokeInvite`, `RedeemInvite`), the
waiting room (`ListPendingUsers`, `ApproveUser`, `RejectUser`,
`SetWaitingRoom` — newly joined users can be held for per-user approval),
moderation (`KickUser`, `BanUser`, `UnbanUser`, `MuteUser`, `UnmuteUser`,
`ReportUser`, `DeleteMessage`), and the audit log (`ListAuditEvents`). Each
server has a single admin, who can assign moderator roles; the host also has
the admin page and the break-glass CLI path (out of scope for this crate's
runtime — the admin page is a separate surface authenticated with password +
OTP).

## Data layer

SQLite behind a data-op interface, kept portable (no engine-specific types)
as the natural seam for a future Postgres backend. The schema lives in
`schema/` as ordered migrations: each is applied exactly once at connect and
recorded in a `schema_migrations` version table, and a database that already
has the schema but no version table is baselined rather than re-migrated.
The schema carries sixteen tables:

- **Chat state:** `messages` (current folded state, one row per message,
  tombstones for deletes) and `events` (the append-only audit/moderation
  log: one global monotonic sequence, retained in full, never pruned — every
  notable action appends a row). The split is the point: `messages` is
  optimized for the chat read path; `events` is the durable "everything that
  happened" trail.
- **Identity:** `devices`, `users`, `pairing_chain`
  ([identity.md](identity.md)).
- **Access and structure:** `channels` (one table, type-discriminated),
  `roles`, `user_roles`, `last_read`, `invites`, `pending_users`, `settings`.
- **Moderation:** `bans`, `mutes`, and the audit `events` above.
- **DMs:** `dm_keys` (the keyserver's public-key store) and `dm_channels`
  (the canonical user pairs).

## Deployment posture

Single binary, embedded SQLite, expected to run on externally-limited disk;
the app reports usage and fails uploads gracefully when the disk is full
rather than quota-ing.

**Container.** A `Containerfile` at the repo root stands up the server and a
coturn TURN relay in one container, run by a single entrypoint. The
entrypoint generates the TURN shared secret once into the data volume and
reuses it across restarts — so a credential handed to a client before a
restart still validates — writes coturn's `use-auth-secret` configuration,
and starts both processes, exiting if either dies. Point `HARMONY_TURN_URL`
at the relay's public address so clients are handed it; one persistent volume
holds the database and the secret. The TURN listener port and the relay port
range must be reachable from clients.

**Upgrades.** The schema is a set of ordered migrations applied at connect,
so starting a new binary against an existing database brings it up to date
without hand-recreating anything. A schema change is a new numbered file in
`schema/` plus an entry in the migration list.

**Backups.** `harmony-server backup <dest>` writes a consistent snapshot
with SQLite's `VACUUM INTO` and exits, so it is safe to run while the server
is serving and can be driven by hand or from cron. It reads committed state
including anything still in the write-ahead log, which copying the database
file alone would miss, and it opens the source without applying migrations,
so a backup never mutates the database it snapshots.

**Restore.** Stop the server, remove the database file and any `-wal` /
`-shm` files beside it, copy the snapshot into place as the database file,
then start the server again; migrations bring the schema up to date on
connect.