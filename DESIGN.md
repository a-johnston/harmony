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
- **End-to-end encryption.** Content is server-readable by default so the operator can moderate it. See Trust model.
- **Cross-server identity.** A user on two servers is two unrelated identities, with nothing tying them together.
- **Native mobile apps.** Mobile is served by the web client.

### Trust model

The server operator can read all content: every channel, every DM, every file. This is a deliberate default, putting moderation above user privacy. A home server should not be the host for encrypted chats sharing terrible things or coordinating harassment, and people who want encrypted conversations have other tools for that.

E2EE is deliberately not offered as a setup-time option either. Supporting both plaintext and E2EE flows means supporting two products: key distribution, rekeying on member join/leave, search and moderation that work in only one mode, and a dual support burden. One mode, chosen for the mission, is the honest scope.

The consequence is that a malicious operator can read everything and impersonate the server to clients. The design assumes the operator is a trusted friend/community host; if that assumption doesn't hold, E2EE would be required, which is out of scope here.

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
  - primarily bridged via the server. The host is expected to have reliable uplink (voice runs ~50-100 kbps per participant), and a single relay path sidesteps both NAT traversal (no STUN/TURN to deploy) and the scaling limits of a peer mesh.
  - p2p remains an option where lower latency matters; the host's uplink, not the average peer's, is the resource to plan around.
  - possible later optimization: peer-assisted relaying, where peers poll each other's topology and route through the best-connected peer (two machines on one LAN could stream once over wire rather than twice over wifi). An open idea, not v1.
  - local noise suppression
    - ideally modular for easy experimentation between different models (https://github.com/rikorose/deepfilternet seems good)
- webcam video/screen sharing
  - focus on high-bitrate video with options to balance latency and quality as needed
  - p2p from the start where the platform allows: video is more latency-sensitive than voice, and relaying every viewer off the host is the scaling concern the voice path avoids
  - offered only on platforms that support the needed capabilities (screen capture, eg, is unavailable in iOS Safari) and not offered otherwise
- File sharing
  - uploading and max filesize are gated by role
  - no automated retention. The admin page lists stored files (sortable by size or age) plus total disk usage, with options to clean up old/large files or old message history. Deployments are expected to run on externally-limited disk; the app does not quota, it reports usage and fails uploads gracefully when the disk is full.
- DMs are local to the server and server-readable. A DM is a seq'd conversation like a channel (a direct channel), reusing the same ordering, sync, and last-read machinery. It is separate from channels only as a UI/organization distinction, not as a second mechanism.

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

As briefly mentioned above, user identity is tied to device identity, and devices can sign for one another to chain them and allow multiple devices to authenticate as a given user. There is no central server which authenticates user logins and no way to recover an account from a password if all devices are lost. The first device used to join a server is considered the "root" device for that server, and so connecting from other devices requires that device to be paired to the original device. For example, if we have device A, device B, user U1 and server S1, we might see the flow:

- A connects to S1, registers a new user U1
  - S1 tracks A's public key as U1's root device
- B connects to S1, no existing user
- B scans a qr / copies a code from A or vice versa to pair the two devices
  - A now carries a signed pairing from B and vice versa
- B reconnects to S1, advertises its own key and the signed pairing from A
  - S1 recognizes A's signature and allows B to connect as U1
  - S1 associates B with U1, but keeps A as the "root" device

If we extend this to a second server S2 and a second user U2:

- B connects to S2 and registers a new user U2
  - S2 associates U2 with B as the root device
- A connects to S2 and connects as U2
  - A already carries B's signed pairing, which S2 recognizes
  - S2 associates A with U2 but keeps B as the "root" device

Pairings are device-level, not scoped to a single server: a pairing created on one server is the same pairing presented on another. The two users U1 and U2 remain unrelated; only the devices and their pairings are shared.

#### Device secret

Each user also holds a secret — a password or passphrase — that is never stored on any device and never kept in memory outside a signing or unwrapping operation. It serves two purposes:

- Unwrapping device key material on devices that cannot store it in a system keychain (symmetric decryption of the local key store).
- Authorizing pairing and root-device transfer events.

This is the weakest part of the design and is treated as such. What it buys: a thief with a stolen, unlocked device can use the existing session, but cannot pair new devices or migrate the root device without the secret — the account can be used but not taken. What it does not buy: a stolen unlocked device remains usable until a revocation propagates (below), and a thief who learns the secret has everything. There is no centralized login here, so there is no centralized revocation either; that window is accepted.

#### Revocation and precedence

- A device can un-pair from another device; each server tracks the un-pair entries that its own devices present.
- The root device's statements take precedence. If A presents "B is unpaired", the server rejects B's connection even if B advertises a pairing signed by A. A non-root device can never sever the root or override the root's revocations.
- A client pushes its current un-pair/revocation state to each server when it connects. Until some device carrying the updated state reconnects, a server may still accept a device that has been unpaired. This window is inherent to having no central revocation service, and is accepted; the device secret limits what a thief can do inside it.

Un-pairing severs the chain but does not move root: after A un-pairs from B, A can still connect as U1, but B remains the root device for U2 on S2, so A cannot connect as U2 until root is migrated or reassigned.

#### Root device migration

Migration is for moving between devices the user still controls — a phone lost but the PC in hand, or intentionally transferring off a device that will be wiped or sold. It is not a takeover defense: a thief holding the root device's key can sign a transfer message indistinguishable from the real root's. The device secret is what stops this, since transfers require it.

Mechanism: during pairing, alongside the pairing message, a root-transfer message signed by both devices is added to the chain. Servers tracking the old root switch to the new root the next time either device connects (both carry the signed message). In practice it's easier to lose a phone than an entire PC, so making the PC the root device for both users is the safer default.

#### Account recovery

If all devices are lost, the options are:

- Server admins manually change what device is the root device for a given user, picking from the list of prior devices the server has tracked. The sketchiest option — it requires out-of-band communication and lets the admin silently take over an account — but relatively easy to implement, and available through the admin page or the break-glass CLI.
- Per-user recovery code generation to associate a user with a new device. Probably the safest, simplest option, although it requires the user to track this file somehow and is its own vector for takeover. Whether this shares the device secret or is a separate artifact is an open detail.
- Root migration while the user still controls both devices (see above), which covers the common "lost one device, kept another" case without admin involvement.

This all is assuming the user chooses to unpair the device - an old phone sitting in a drawer doesn't technically need to be unpaired or migrated off of, even if it might be desirable in some cases.

### Protocol

The wire protocol is a single long-lived WebSocket connection per device carrying a compact binary envelope (leaning bincode; simple and versioned). Each frame is a type tag, a length, and a payload; the payload field set is defined together with the data model. One connection multiplexes two directions:

- **Event stream (server -> client):** new messages, edits/deletes, membership changes, presence, typing, and sync summaries. The server pushes; clients never poll.
- **RPC (client -> server):** send/edit/delete, upload, fetch history, report-read, and voice/video join. Requests and responses are correlated by a request id.

#### Connection and auth handshake

On connect the device proves possession of its keypair (challenge-response) and presents its **full pairing chain**. The chain is presented on every connect, not only by non-root devices: it also carries un-pair/revocation entries, so presenting it is how a device propagates its current revocation state to the server (see Revocation and precedence). The server validates the chain against the device keys it has tracked for that user and replies with the device's identity (root plus paired devices), the users it may act as, and a resume token. The resume token is reserved for a future cheap-resume optimization; v1 always does a full reconnect + summary (see Sync). The protocol version is negotiated here.

#### Messages and ordering

A channel is an append-only **event log** ordered by a **server-assigned monotonic sequence id**. Every mutation is an event — `NewMessage`, `Edit`, or `Delete` — and clients fold events into current message state, so the log is the single source of truth and replaying events since a cursor reconstructs it exactly. History pages return folded message content; gap-fill since a cursor replays raw events. The server is authoritative for ordering and clients never assign ids, so ordering, history, and catch-up stay consistent across devices with no conflict resolution. When a client sends a message, the server assigns its seq and acks the RPC with that seq, so the sender can display and cursor-advance on their own message without polling for it.

#### Sync

The server stores a **last-read seq per user per channel** so new-message indicators are correct and consistent across a user's devices. Clients ACK reads to the server as the user views them (eg when a channel is opened and scrolled to the bottom; the exact trigger is an open detail) rather than batching or deferring them, so unread state converges promptly — avoiding the common failure where read receipts never reach the backend and channels stay marked new until manually cleared. Because last-read is server-owned, every device reads the same value. On (re)connect the server sends a **summary**: the latest seq per visible channel plus the user's last-read seq per channel. The client does not immediately hydrate recent history for every channel; it loads the most recent page or two lazily, when the channel is selected or once higher-priority loads are done. Gaps are fetched explicitly: a client asks for events in `(cursor, latest]` for a channel and pages history (folded message content) with a `seq < N, limit K` request.

#### Voice and video

WebRTC signaling (SDP/ICE) rides the same connection. Voice is bridged via the server; video/screen sharing is p2p where the platform allows (see Application). Peer-topology relay selection, if adopted, is also driven over this connection.

### Deployment

- Single binary with an embedded SQLite database; can be run via docker.
- Data operations sit behind an interface from the start. That is ordinary code cleanliness, and it is the natural seam for a future Postgres backend; keep the schema portable and the SQL simple (no engine-specific types), but ship SQLite only until a real deployment demands more.
- Expected to run on externally-limited disk; see File sharing for the retention posture.

### TODO

- Specific data model, including the protocol envelope's payload field set (the two are coupled; define together).
- Backup/restore and server upgrade story.
- UI stack choice (tauri vs dioxus).