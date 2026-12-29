# Roadmap

Direction and planned future work. **Everything here is explicitly *not* part
of the current system** — the per-system docs describe what is built; this
doc is where what comes next is tracked. Items move out of this file into the
system docs as they land.

This file supersedes `PLAN.md` (repo root), which predates the build order
actually taken and is stale.

## Open questions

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
- **Desktop video.** Desktop voice is audio-only; a desktop camera track and
  the video grid the web target has would follow the bridged-video work.
- **Desktop voice: device selection.** Let users pick input/output devices
  instead of always taking the system default; handle Bluetooth hands-free
  rate renegotiation (cpal exposes no actual stream rate).
- **Voice isolation / echo cancellation.** An optional open-source voice
  isolation model and echo cancellation over the raw desktop capture stream
  (reverb and leak are inherent to the raw stream today).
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
- **Multiple identities per device (virtual devices).** Let one physical
  device host several virtual devices — independent identities, each with its
  own chain — and choose which identity to present. A virtual device presents
  one identity per connection: the one it owns, or one it paired into. The
  server resolves the connection from the presented chain's root, so a paired
  device connects as the account it paired with rather than being pinned to
  its own (this resolution has landed; the old handshake guard is retired).
  Selection is global — one identity across all servers — since a device being
  different users on different servers at once is odd, and the niche case is
  two devices/profiles. The client identity vault and the settings picker
  (present, switch, remove) have landed, and so has the explicit join flow: a
  first-run setup screen that mints the local identity only on confirmation,
  and a join prompt that turns a server's unknown identity into an explicit
  join-as-new / switch-to-a-known / cancel decision over idempotent
  registration (the server no longer creates a user implicitly). What remains
  is pairing into an already-paired identity, which needs a fold consent-model
  decision.
- **Pairing fingerprint hint.** Each side of the pairing wizard is shown the
  *other's* key fingerprint, yet the hint says to continue if the fingerprints
  match — the two values differ by design, so the out-of-band comparison (and
  the MITM protection it is meant to provide) is worth a closer look.
- **Peer-assisted relaying.** Peers poll each other's topology and route
  through the best-connected peer (two machines on one LAN streaming once
  over wire rather than twice over wifi). An open idea, not planned.