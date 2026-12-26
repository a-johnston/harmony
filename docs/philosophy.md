# Philosophy

What Harmony is, why it exists, and the stances that constrain its design.
The fuller design argument — including the data model and protocol sketch —
lives in [DESIGN.md](../DESIGN.md); this doc states the principles and the
lines they draw.

## What Harmony is

A self-hosted chat server and client for friend communities: text channels,
voice channels, and end-to-end encrypted direct messages, in the shape people
know from Discord/Slack, but built to be run by the community it serves.

The goals, in priority order:

- **Open source, fully.** Server and client are AGPL. There is no closed
  component and no paid tier.
- **Free and self-hostable.** One binary, an embedded SQLite database, and a
  single forwarded port. No accounts service, no telemetry, no advertising.
- **Fast and efficient.** A Rust server and a Rust client compiled to native
  code and to WebAssembly; no Electron.
- **High-quality voice.** Peer-to-peer WebRTC with no bitrate throttling,
  because voice channels stay small enough that a mesh scales and a relay
  would only add a middleman.

The target is a home server or a small community server run by a trusted
host — not a planet-scale platform. Several design choices below follow
directly from that scale.

## Non-goals

- **Federation and cross-server communication.** One server is one community.
  There is no shared identity and no messaging across servers; a user on two
  servers is two unrelated identities. Federated protocols do not fit this
  account model, and a friend-community server does not need them.
- **End-to-end encryption for channels.** Channels stay server-readable so
  the operator can moderate them (see Trust model). DMs are the deliberate
  exception.
- **Cross-server identity.** Linking a user across servers would hand every
  operator a stable correlation handle for weak assurance. Devices and their
  pairings are shared across servers; user identities are per-server.
- **Native mobile apps.** Mobile is served by the web client. (Mobile web has
  no reliable background push, so real-time notification on mobile is limited;
  this is accepted.)

## Trust model

The operator's reach is deliberately split, and the split is the product's
central trust decision:

- **Channels and their media are server-readable.** The operator can read
  every channel message. Moderation sits above user privacy for community
  spaces: a home server should not host channels that share terrible things
  or coordinate harassment, and moderators need to read what they moderate.
- **DMs are always end-to-end encrypted — a rule, not an opt-in.** DM text is
  encrypted to the recipient before it reaches storage, so the operator can
  route and store DMs but cannot read them. This is a *can't*, not a *hard
  to*. The trade: DM content cannot be moderated, so users block or report
  the *person*, not the message.

Why not encrypt channels too: channel membership changes over time, and
encrypting channel content would mean new members cannot access old messages
written before they joined. Preserving history across joins and leaves while
keeping content encrypted is a large complexity cost that does not fully
close the moderation hole anyway.

**The server doubles as a trusted keyserver** for DM keys: it stores and
serves each user's public DM key. Two honest caveats follow:

1. *Keyserver trust is the soft spot.* The operator controls key
   distribution, so a malicious one could substitute keys and man-in-the-middle
   a conversation. E2EE defeats casual snooping of stored DMs, not an active
   key-substitution attack. Defeating that would mean verifying key
   fingerprints out-of-band.
2. *A malicious operator can still read all channel content and impersonate
   the server.* The design assumes the operator is a trusted friend or
   community host; E2EE DMs reduce but do not eliminate the trust required.

Considered and deferred, not prioritized: per-message signing with the device
key (non-repudiation plus replay protection) and on-disk encryption.

## Identity without a login service

There is no central account service and no password login. A user *is* a
device: each device generates an ML-DSA keypair that signs for authentication
and authorizes other devices. Identity is a hash-chained event log of
pairing, un-pair, and root-transfer events; the server folds the log and
treats the devices reachable from the current root as the user's devices.
Authorization is reachability, and the server's stored history is
authoritative — a device cannot hide a revocation by omitting it.

The consequences are accepted deliberately:

- **There is no password to recover an account with.** If all devices are
  lost, recovery goes through an admin picking a prior device, a per-user
  recovery artifact, or root migration while the user still controls a device.
- **There is no centralized revocation.** Until a device carrying the updated
  chain reconnects, a server that has not seen a revocation may still accept
  the unpaired device. This window is inherent and accepted.
- **A device secret bounds what theft can do.** Each device carries a
  user-entered secret (never stored) that derives a transfer key bound to the
  device key. A thief with an unlocked device can use the session but cannot
  pair new devices or move the root without the secret: the account can be
  used but not taken. This is the weakest link and is treated as such.

The full scheme — genesis events, merge-commit pairings, transitive un-pair,
root migration — is in [identity.md](identity.md).

## Post-quantum, by construction

All asymmetric cryptography is post-quantum:

- **Device signing and auth: ML-DSA-44** (FIPS 204, lattice-based, ~128-bit
  security).
- **DM key establishment: ML-KEM-768** (FIPS 203), authenticated by the
  device's ML-DSA key.
- **Message content: ChaCha20-Poly1305**, a fast symmetric AEAD, so the
  expensive asymmetric work happens at setup, not per message.
- **Secret-derived keys: Argon2id**, a memory-hard KDF.

This is a deliberate stance against 256-bit elliptic curves (P-256,
Curve25519/Ed25519), which current advisories treat as likely broken or
significantly weakened by classical cryptanalysis. The parameter sets are the
single point of change in the `crypto` crate: bumping `MlDsa44` to
`MlDsa65`/`MlDsa87` or `MlKem768` to `MlKem1024` raises the security level
without touching the architecture.

## Engineering principles

These rules shaped the codebase's shape and are enforced by its structure
(see [architecture.md](architecture.md)):

- **True state.** The server is the single source of truth. Clients render
  only server-confirmed state and never assume a request succeeded: every
  mutating action is a request, confirmed by a broadcast or reverted by a
  correlated error.
- **Security logic is pure and isolated.** The identity fold, the crypto
  primitives, the permission checks, and the client's connection state machine
  live in crates with no I/O, no async runtime, and no UI dependencies, so
  they can be analyzed and tested in isolation.
- **The front end never touches the wire.** Envelopes, keys, and ciphertext
  never reach UI code: a pure client core turns frames into events, and the
  front end renders events and issues intents.
- **The server owns ordering.** Sequence numbers are server-assigned; clients
  never mint ids, so ordering, history, and catch-up stay consistent across
  devices with no conflict resolution.
- **p2p by default, relay when it actually helps.** Voice is a peer mesh;
  server-bridged modes are fallbacks to revisit if a use case outgrows the
  mesh, not the default path.