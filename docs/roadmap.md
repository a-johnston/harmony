# Roadmap

Direction and planned future work. **Everything here is explicitly *not* part
of the current system** — the per-system docs describe what is built; this
doc is where what comes next is tracked. Items move out of this file into the
system docs as they land.

This file supersedes `PLAN.md` (repo root), which predates the build order
actually taken and is stale.

## Open questions

- **Desktop voice.** The desktop target has no webview-provided WebRTC, and
  the native `webrtc-rs` path is dormant (its crypto backends do not support
  wasm, and it was never wired into the app). Whether desktop voice is worth
  a native WebRTC integration, or stays web-only, is an open decision.
- **Device unpairing flow.** An un-pair can be signed and folded, and the
  server already rejects devices unauthorized in its stored history, but there
  is no user-facing flow to unpair a device or propagate the event: identity
  events reach the server only via the chain a device presents at connect.
  Initiation, propagation, mid-session revocation, and client-side key/DM
  cleanup are deferred device-lifecycle work.
- **DM attachments.** The design calls for DM attachments encrypted before
  storage and channel attachments server-readable, gated by role and max
  filesize; the attachment path is not built yet.
- **Backups and server upgrade story.** Not designed; needed before real
  deployments.

## Longer-term ideas (from TODO.md and the design discussion)

- **Bridged video (relay mode).** Offer server-bridged video alongside p2p
  for the cases where the broadcaster's uplink is the constraint: the
  broadcaster uploads once and the host fans out to viewers. Mirrors the
  voice decision — p2p by default, bridge when it actually helps.
- **Encrypted non-DM channels (moderated E2EE).** Evolve channels from
  server-readable to encrypted, with the server admin key as the first entry
  in the channel's ratchet keychain: the server keeps access control but
  cannot read content. Caveats to work out first: it does not remove trust
  outright (the host still sees metadata and controls key distribution), the
  admin key becomes load-bearing for moderation, and group ratchets are the
  hard part.
- **Per-message signing and on-disk encryption.** Considered and deferred in
  the trust model (non-repudiation plus replay protection; encryption at
  rest). If on-disk encryption is ever added, its key must not be derived
  from the admin password, so the break-glass path stays simple.
- **Peer-assisted relaying.** Peers poll each other's topology and route
  through the best-connected peer (two machines on one LAN streaming once
  over wire rather than twice over wifi). An open idea, not planned.