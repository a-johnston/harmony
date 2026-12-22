## Harmony (working title)

### Motivation

Discord is a popular piece of software for keeping in touch with friends and various communities, but like many other companies and pieces of software it is pulled in several directions and ultimately degrades itself in order to carve out more profit. As a VC backed piece of software, this trajectory is in some ways inevitable. However, much of its design does still work well, and despite its shortcomings it still offers a useful foundation to start designing something new. There have been several projects which have started from this same place but none of them match all of my specific goals, after having reviewed them. Such goals and (in my view) improvements over discord include:

- Fully open source server and client code (AGPL licensed, compared to discord closed source)
- Fully free to use and self-host (discord has paid options and lots of in-app advertising)
- Fast and efficient (discord is an electron app, although they have been working more recently on a rust rewrite)
- High-quality voice/video streaming (discord aggressively limits bitrates even for paid users)

Projects which come close to this but don't achieve it include https://github.com/ancsemi/Haven (Electron-based, which is my main issue with it, but otherwise solid in design and features, and AGPL like this project will be) and https://griasdi.github.io/ (closed source, targets a few things that here are non-goals).

Throughout this doc, a "server" means a single deployment: one community, one admin, one database. Several servers can run on one box.

### Non-goals

- **Federation and cross-server communication.** One server is one community, and there is no messaging or shared identity across servers. Existing federated protocols (Matrix, atproto, ...) don't fit the account model here, and a home server hosting a friend community doesn't need them.
- **End-to-end encryption for channels.** Channels stay server-readable so the operator can moderate them. DMs are the deliberate exception and are always E2EE — see Trust model.
- **Cross-server identity.** A user on two servers is two unrelated identities, with nothing tying them together.
- **Native mobile apps.** Mobile is served by the web client.

### Trust model

The operator's reach is deliberately split. **Channels and their media are server-readable** — the operator can read every channel message and see every channel attachment. This puts moderation above user privacy for community spaces: a home server should not be the host for channels sharing terrible things or coordinating harassment, and mods need to be able to read what they moderate.

**DMs are the exception, and they are always end-to-end encrypted** — a rule, not an opt-in. DM text and DM attachments are encrypted to the recipient before they reach storage, so the operator can route and store DMs but cannot read them. That is what lets friends stop worrying about snooping: it is a *can't*, not a *hard to*. The trade is that DM content cannot be moderated — mods cannot read a reported DM, so users block or report the *person*, not the message.

Why not E2EE channels too? Channel membership changes over time, and encrypting channel content would mean new members cannot access old messages and attachments, since they were not part of the key agreement when those were written. Preserving history across joins and leaves while keeping content encrypted is a large complexity cost that does not fully close the moderation hole. Channels stay readable; DMs stay private.

How DM E2EE works, at a sketch level: the server doubles as a **trusted keyserver**, storing and serving each user's public key. Paired devices establish a shared secret at pairing time, and each holds the key material needed to decrypt, so every one of a user's devices can read their DMs — not just the device a message was addressed to — and losing one device does not lose DM history. A sender fetches the recipient's public key from the keyserver and encrypts to it. Key establishment is post-quantum (**ML-KEM** key encapsulation, authenticated by the device's **ML-DSA** key), and message content is encrypted with a fast **symmetric cipher**, so the expensive asymmetric work happens at setup, not per message.

Two honest caveats. First, **keyserver trust is the soft spot**: the operator controls key *distribution*, so a malicious one could substitute keys and man-in-the-middle a conversation. E2EE defeats casual snooping of stored DMs, not an active key-substitution attack; defeating that would mean verifying key fingerprints out-of-band or through the device pairing. Second, a malicious operator can still read all channel content and impersonate the server to clients. The design assumes the operator is a trusted friend/community host; E2EE DMs reduce but do not eliminate the trust required.

Considered and deferred, not prioritized: per-message signing with the device key (non-repudiation, plus replay protection via sequence numbers) and on-disk encryption. If on-disk encryption is ever added, its key must not be derived from the admin password, so the admin CLI break-glass path stays simple.

### High-level design and features

#### Stack

- Primarily rust.
- Cross-platform: windows/linux/macos and web. Mobile is served by the web client; note that mobile web has no reliable background push (iOS Web Push requires a home-screen PWA), so real-time notification on mobile is limited.
- The UI stack is an open choice between tauri and dioxus. Both render through the system webview, so WebRTC/codec behavior varies by platform (WebKitGTK on Linux in particular). Dioxus additionally keeps the UI in rust and can target the web (WASM), which could share one codebase between desktop and web.
- AGPL licensed, server and client.

#### Devices and users

- Each user identity is tied to a single server.
- Each device generates a keypair which is used for signing and auth, including authorizing other devices to access the same users (eg desktop and phone logging in and seeing the same user).
- Each device can be associated with at most one user per server, but can be used across many different servers.
- The server tracks the public keys of every device a user has authorized, so it can validate pairing signatures against the devices it has historically seen for that user.
- There is no cross-server identity. Linking a user across servers (eg via a public slug for the root device key) would hand every operator a stable correlation handle for weak assurance, and any such slug would depend on which device happened to connect first.

#### Application

- Built around an arbitrary and configurable setup of individual channels.
- Text channels
  - supports custom emojis, images, gifs, embedded video
  - content is server-readable (see Trust model)
- Voice channels
  - focus on high-quality audio
  - p2p via WebRTC for v1. Voice channels stay small in practice, so a peer mesh's scaling limits and the host-uplink concern don't bind, and p2p avoids running an audio relay. This does bring back NAT traversal (STUN, with TURN as a fallback for hard-NAT peers) that a bridged relay would have sidestepped.
  - server-bridged voice remains the best option for larger channels — one relay path scales better than a mesh and concentrates load on the host's reliable uplink — and is the fallback to revisit if voice channels outgrow what a mesh handles.
  - possible later optimization: peer-assisted relaying, where peers poll each other's topology and route through the best-connected peer (two machines on one LAN could stream once over wire rather than twice over wifi). An open idea, not v1.
  - local noise suppression
    - ideally modular for easy experimentation between different models (https://github.com/rikorose/deepfilternet seems good)
- webcam video/screen sharing
  - focus on high-bitrate video with options to balance latency and quality as needed
  - p2p from the start where the platform allows: video is more latency-sensitive than voice, and relaying every viewer's stream off the host doesn't scale
  - offered only on platforms that support the needed capabilities (screen capture, eg, is unavailable in iOS Safari) and not offered otherwise
- File sharing
  - uploading and max filesize are gated by role
  - attachments are stored as opaque binary blobs regardless of encryption; DM attachments are encrypted before storage, channel attachments are server-readable (see Trust model)
  - no automated retention. The admin page lists stored files (sortable by size or age) plus total disk usage, with options to clean up old/large files or old message history. Deployments are expected to run on externally-limited disk; the app does not quota, it reports usage and fails uploads gracefully when the disk is full.
- DMs are local to the server and end-to-end encrypted (see Trust model). A DM is a seq'd conversation like a channel (a direct channel), reusing the same ordering, sync, and last-read machinery. It is separate from channels only as a UI/organization distinction, not as a second mechanism.

#### Administration

- Users are grouped into roles with a default baseline role. Roles are linearly ordered, discord-style: permissions accumulate across a user's roles, the admin permission overrides all checks, and a user who can modify role permissions can only modify roles strictly below their highest role (never their own or the admin's).
- Certain actions are gated by role server-wide
  - Ability to send DMs to users within the server
  - Creating/invalidating invites
  - Uploading and max filesize for files/media
  - Creating/modifying/removing channels
  - Kicking/banning/muting users
  - Modifying role permissions
- Other actions are gated by role per channel
  - Visibility of channel
  - Sending and reading messages in text channels
  - Joining and speaking in voice channels
- Moderation controls are in scope to extend: kicking/banning/muting, message deletion, rate limits, and user reporting, with every admin and moderator action written to an audit log.
- Each server has a single admin, who can assign moderator roles to other users.
- Server host gets dedicated admin page and sets an admin password during setup
  - The admin page is a separate surface authenticated with password + OTP. Keeping it local/private-network-only is a deployment choice (the single-forwarded-port self-host setup), not a design constraint; remote admin with password + OTP is acceptable.
  - From here, admin can be given to a particular account based on their root device id
- Admin user can access settings either through this page or the main app once their device has been authorized as the server admin
- Admin has access to additional server-level settings such as
  - Newly joined users joining a waiting room and not getting server access until direct per-user approval
  - Changing the root device expected for a given user to a different previously used device as a vector for account recovery
- Break-glass recovery: the host has shell access to the server box, so a server-side admin CLI can recover a lost admin without going through the app. First pass: list and approve waiting-room users, and promote a user to admin. This path only stays simple if nothing else (eg on-disk encryption) is keyed off the admin password.

### Device signing scheme

Device keys are **ML-DSA** (FIPS 204, lattice-based), not Ed25519 / 256-bit ECC. The Dec 2026 NSA advisory treats 256-bit elliptic curves (P-256, Curve25519/X25519/Ed25519) as likely broken or significantly weakened by classical, AI-driven cryptanalysis; ML-DSA is unaffected. The parameter set (ML-DSA-44, ~128-bit) is the single point of change in the `crypto` crate.

As briefly mentioned above, user identity is tied to device identity: devices sign for one another to authorize further devices to authenticate as a given user. There is no central server which authenticates user logins and no way to recover an account from a password if all devices are lost.

Each device, at setup — before it is shared with any server or linked to another — allocates its identity anchor. It generates an ML-DSA keypair; the user enters a **per-device secret** (see Device secret); the device derives a **transfer key** from that secret bound to the device key (a memory-hard KDF) and commits its public half; and it emits a **genesis event** naming the device key and the transfer-key commitment. The genesis is an unsigned trust anchor — there is no earlier key to sign with — and it is the moment the device is most trusted: it attests only to itself and makes no claim about any other device.

A user's authorization history is a **hash-chained event log forming a DAG**. Every event is content-addressed and links to its parent by hash, so editing, dropping, or reordering any event breaks every descendant's link and makes a fork point locatable. Above the genesis events sit three kinds of signed event:

- **Pairing** is a **merge-commit** that joins two device histories. It carries **two parents** — the effective heads of the two chains being joined, possibly just two genesis events — and **explicitly names the root device** as of that moment. It is **co-signed by both devices**, so the named root is non-disputable. Anchored to specific parent hashes, it cannot be re-added after a later un-pair: re-pairing would need a new event with different parents, and the original signatures will not verify against it.
- **Un-pair** revokes a device.
- **Root transfer** moves the root to another device; only the current root may sign it.

**Authorization is reachability.** The server folds the log into an authorization graph (nodes are device keys, an edge where one device authorized another) and treats the devices **reachable from the root** as the ones associated with the user. Un-pairing removes a device and isolates anything reachable only through it — transitive un-pair falls out of reachability, with no explicit descendant events — and a later edge from the root re-authorizes an isolated device. Authorization is a property of the *current* graph, not a one-way blacklist. An event is accepted only if its signer was reachable from the root **at the moment the server accepted it**, so an event from an already-unpaired device is rejected even if it was signed while the signer was still authorized.

For example, with device A, device B, user U1 and server S1: A connects and presents its genesis; S1, seeing A's key for the first time, creates U1 rooted at A. B is set up (its own genesis) and pairs with A out-of-band; the pairing merge-commit joins their histories and names A as root. When B reconnects and presents the merged history, S1 folds it — A is root, both are reachable — and associates B with U1. Presenting the same events to a second server S2 creates an unrelated user U2: devices and pairings are shared across servers, but user identity is per-server.

Pairings are device-level, not scoped to a single server: a pairing created on one server is the same pairing presented on another. The two users U1 and U2 remain unrelated; only the devices and their pairings are shared.

**The server holds the full graph; each device holds a view.** Devices pair out-of-band and sync opportunistically — device-to-device events do not necessarily pass through any single server — so divergent views are normal, not exceptional. Each device presents a chain that is a *subset* of the full graph the server tracks, and the server is always merging divergent views. The server's stored history is authoritative: it folds the union of what it has stored and what a device presents, so a device cannot hide a revocation or slip in a conflicting event by omitting what the server already knows.

#### Device secret

Each device carries its own secret — a password or passphrase — entered when the device is set up. It is never stored on the device and never kept in memory outside a signing or unwrapping operation. If the user chooses to reuse one secret across devices, that is their choice; the design neither requires nor depends on it. The secret serves two purposes:

- Unwrapping device key material on devices that cannot store it in a system keychain (symmetric decryption of the local key store).
- Deriving the device's **transfer key**, bound to the device key by Argon2id, a memory-hard KDF. The transfer key's public half is committed in the device's genesis, and pairing, un-pair, and root-transfer events are additionally signed by the transfer key — proving the approver knows the secret, not merely controls the device. A thief with an unlocked device has the device key but not the secret-derived key, so cannot produce that second signature.

This is the weakest part of the design and is treated as such. What it buys: a thief with a stolen, unlocked device can use the existing session, but cannot pair new devices or migrate the root device without the secret — the account can be used but not taken. What it does not buy: a stolen unlocked device remains usable until a revocation propagates (below), and a thief who learns the secret has everything. There is no centralized login here, so there is no centralized revocation either; that window is accepted.

#### Revocation

- A device can un-pair another device; the un-pair is an event in the log. Because authorization is reachability from the root, removing a device also isolates anything reachable only through it — transitive un-pair falls out of the graph, with no explicit descendant events — and a later edge from the root re-authorizes an isolated device.
- The server's stored history is authoritative. A device presenting a chain that omits a revocation the server has already accepted is rejected: the server folds the union of stored and presented events, so a revocation cannot be hidden by omission.
- The root cannot be un-paired, and only the root can move the root (by transfer). An event is accepted only if its signer was reachable from the root at the moment of acceptance, so events signed by an already-unpaired device are rejected.
- Until some device carrying the updated chain reconnects, a server that has not yet seen a revocation may still accept the unpaired device. This window is inherent to having no central revocation service, and is accepted; the device secret limits what a thief can do inside it.

Un-pairing severs the chain but does not move root: after A un-pairs from B, A can still connect as U1, but B remains the root device for U2 on S2, so A cannot connect as U2 until root is migrated or reassigned.

#### Root device migration

Migration is for moving between devices the user still controls — a phone lost but the PC in hand, or intentionally transferring off a device that will be wiped or sold. It is not a takeover defense: a thief holding the root device's key can sign a transfer message indistinguishable from the real root's. The device secret is what stops this, since transfers require it.

Mechanism: a root transfer is an event in the log signed by the current root, naming the device that becomes the new root. Servers tracking the old root switch to the new root the next time either device connects and presents the updated chain. In practice it's easier to lose a phone than an entire PC, so making the PC the root device for both users is the safer default.

#### Account recovery

If all devices are lost, the options are:

- Server admins manually change what device is the root device for a given user, picking from the list of prior devices the server has tracked. The sketchiest option — it requires out-of-band communication and lets the admin silently take over an account — but relatively easy to implement, and available through the admin page or the break-glass CLI.
- Per-user recovery code generation to associate a user with a new device. Probably the safest, simplest option, although it requires the user to track this file somehow and is its own vector for takeover. Whether this shares the device secret or is a separate artifact is an open detail.
- Root migration while the user still controls both devices (see above), which covers the common "lost one device, kept another" case without admin involvement.

This all is assuming the user chooses to unpair the device - an old phone sitting in a drawer doesn't technically need to be unpaired or migrated off of, even if it might be desirable in some cases.

### Data model

Storage is SQLite behind the data-op interface (see Deployment), kept portable with no engine-specific types. Two tables carry the message load and serve different jobs; the rest support identity, access, and the audit trail.

**Chat state and the audit log**

- `messages` — current state of each message, one row per message. Key fields: `channel_id`, `author` (user id — compact and server-assigned, not the sender's full device key), `position_seq` (per-channel, set at creation, never changes — the message's chronological slot), `revision_seq` (per-channel, bumped on every create/edit/delete — the gap-fill change marker), `content` (plaintext for channels, ciphertext for DMs), `edited_at`, and `deleted_at` (deletes are tombstones so gap-fill can replay them). History filters `deleted_at IS NULL` and orders by `position_seq`; gap-fill reads `revision_seq > cursor`. Edits update the row in place — no version rows — so a perpetually-edited message is just one row whose `revision_seq` climbs.
- `events` — the server's append-only audit/moderation log: one global monotonic sequence, retained in full. Every notable action appends a row — chat mutations (lightweight references to the `messages` row: who sent/edited/deleted what) plus non-chat events (moderation actions, membership and role changes, channel CRUD, invites, admin actions). This is the single complete stream the moderation log reads, and it is deliberately not pruned.

The split is the point: `messages` is optimized for the chat read path (fast, per-channel, folded content), while `events` is the durable "everything that happened" trail. They overlap only in that a chat action appears in both, for different reasons.

**Identity**

- `devices` — each device's public key, the user it is currently authorized for (`user_id`, a cached projection), and its committed transfer-key public half. M1 mapped a device to a user via `users.root_device_key` alone; M4 adds paired devices.
- `users` — the per-server identity. `root_device_key` is the cached projection of the folded chain's root; the chain is the source of truth.
- `pairing_chain` — the raw, append-only **event log** of a user's device authorization: a per-device genesis event naming the device key and transfer commitment, then signed pairing (merge-commit) / un-pair / root-transfer events, each hash-chained to its parent. Stored content-addressed (one row per event, deduplicated by `event_hash`) as immutable blobs with a format version; old entries are never re-encoded, and the fold replays a user's events in acceptance order. The current root and authorized device set are cached in `users.root_device_key` / `devices.user_id` so validation and the admin "pick a prior device" query do not re-fold on every connect. The chain is the source of truth; the projections are caches.
- `dm_keys` (keyserver) — each user's public DM key, served to other users so they can encrypt DMs to them. The matching private key material lives on the user's devices (shared via pairing), never on the server.

**Access and structure**

- `channels` — one table with a type discriminator (text / voice / dm) plus per-type config and visibility. A DM is a `dm`-type channel.
- `roles` — server roles with a linear position and a permission set; `user_roles` maps users to roles. Permissions accumulate across a user's roles and the admin permission overrides all checks (see Administration).
- `last_read` — per user per channel, the last `position_seq` the user has read. Server-owned so every device agrees (see Sync).
- `attachments` — attachment metadata (owner, size, filename) plus a reference into blob storage. Blobs are opaque binary regardless of encryption: DM attachments are encrypted before storage, channel attachments are not.
- `invites` — invite codes, creator, and validity/invalidation state.
- `pending_users` — waiting-room users awaiting per-user approval (see Administration).

**Envelope payload**

The binary envelope (see Protocol) serializes these rows: each event-stream frame and RPC payload carries the relevant identifiers and fields — `channel_id`, message `id`, `position_seq` / `revision_seq`, author, and content or ciphertext — with RPCs correlated by a request id. The exact field set is an implementation detail of the bincode encoding; the shape above is what it serializes.

### Protocol

The wire protocol is a single long-lived WebSocket connection per device carrying a compact binary envelope (leaning bincode; simple and versioned). Each frame is a type tag, a length, and a payload; the payload field set is defined together with the data model. One connection multiplexes two directions:

- **Event stream (server -> client):** new messages, edits/deletes, membership changes, presence, typing, and sync summaries. The server pushes; clients never poll.
- **RPC (client -> server):** send/edit/delete, upload, fetch history, report-read, and voice/video join. Requests and responses are correlated by a request id.

#### Connection and auth handshake

On connect the device proves possession of its keypair (challenge-response), then presents its **full identity chain** — its genesis and the events after it, up to its current head. The chain is presented on every connect, not only by non-root devices: it also carries un-pair/revocation events, so presenting it is how a device propagates its current revocation state to the server (see Revocation). The server folds the presented chain against the history it has already stored for that user, resolves the device to a user, and replies with `AuthOk` (the user id) and an `IdentityState` — the folded root and the set of device keys the server associates with the user. The client renders only this server-confirmed identity (true state). The protocol version is negotiated in the `Auth` frame.

#### Messages and ordering

Message state is tracked per channel and ordered by a **server-assigned monotonic `position_seq`**; every create/edit/delete also bumps a per-channel **`revision_seq`** that marks the change (concrete layout in Data model). The server is authoritative for ordering and clients never assign ids, so ordering, history, and catch-up stay consistent across devices with no conflict resolution. When a client sends a message, the server assigns its seq and acks the RPC with that seq, so the sender can display and cursor-advance on their own message without polling for it.

Sync has two read paths. History pages return folded message content — current state ordered by `position_seq`. Gap-fill returns the messages whose `revision_seq` is past the client's cursor — new, edited, and deleted (tombstoned) alike — which the client applies to its local view by message id. Because the server hands back changed state rather than individual mutations, applying a change by id is idempotent and order-independent, and there is nothing to reconcile.

#### Sync

The server stores a **last-read seq per user per channel** so new-message indicators are correct and consistent across a user's devices. Clients ACK reads to the server as the user views them (eg when a channel is opened and scrolled to the bottom; the exact trigger is an open detail) rather than batching or deferring them, so unread state converges promptly — avoiding the common failure where read receipts never reach the backend and channels stay marked new until manually cleared. Because last-read is server-owned, every device reads the same value. On (re)connect the server sends a **summary**: the latest seq per visible channel plus the user's last-read seq per channel. The client does not immediately hydrate recent history for every channel; it loads the most recent page or two lazily, when the channel is selected or once higher-priority loads are done. Gaps are fetched explicitly: a client fetches the messages changed since its cursor (by `revision_seq`) for a channel, and pages history (folded message content) with a `position_seq < N, limit K` request.

#### Requests, approvals, and true state

The server is the single source of truth and clients render only server-confirmed state — they
never assume a request succeeded. Every state-mutating action (send a message, join a voice
channel, edit, delete) is a **request** the server validates. On success the server **broadcasts
the canonical state** — the message with its assigned `position_seq`, the voice member list, and
so on — to every affected connection; a client moves from a de-emphasized *pending* rendering to
the confirmed one only when that broadcast arrives. On failure the server returns an **error
correlated by the same request id**, and the client reverts its pending change. The reject is one
common path most actions share (undo the pending change, surface the reason), with per-action
customization: a failed message stays visible and marked failed rather than vanishing, so its
content is not lost, while a failed voice join drops the spinner and shows why. Read-only requests
(history, gap-fill) simply return data or an error.

#### Voice and video

WebRTC signaling (SDP/ICE) rides the same connection. Voice and video/screen sharing are both p2p
via WebRTC for v1 (see Application): the server relays signaling but does not relay media.
Server-bridged voice is the fallback to revisit if a voice channel outgrows what a peer mesh
handles. Peer-topology relay selection, if adopted, is also driven over this connection.

### Deployment

- Single binary with an embedded SQLite database; can be run via docker.
- Data operations sit behind an interface from the start. That is ordinary code cleanliness, and it is the natural seam for a future Postgres backend; keep the schema portable and the SQL simple (no engine-specific types), but ship SQLite only until a real deployment demands more.
- Expected to run on externally-limited disk; see File sharing for the retention posture.

### TODO

- Concrete schema and bincode envelope encoding (the data-model structure and envelope shape above are settled; exact columns/types are an implementation task).
- E2EE DM mechanics: how the paired-device shared secret is established and distributed, and whether the DM key is per-user or per-conversation.
- Backup/restore and server upgrade story.
- UI stack choice (tauri vs dioxus).