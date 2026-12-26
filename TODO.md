# Harmony — TODO / future extensions

Possible future extensions, tracked for context but neither scheduled nor
committed. These surfaced during design and implementation discussion; they are
ideas worth keeping, not plans. Promote one here into
[docs/roadmap.md](docs/roadmap.md) when it's time.

## Bridged video (relay mode)

Offer server-bridged video as an option alongside p2p. When the broadcaster's
uplink is the constraint — a weak connection, or a lot of viewers — routing
through the host flips the burden: the broadcaster uploads once and the host
fans out to viewers, on the assumption the host uplink absorbs it (~10 viewers
was the ballpark). webrtc-rs has the building blocks for this (`rtp-forwarder`,
`broadcast`, and `simulcast` examples), so it's a feasible mode rather than a
rewrite. Mirrors the voice decision: p2p by default, bridge when it actually
helps.

## Encrypted non-DM channels (moderated E2EE)

Evolve channels from server-readable to encrypted, with the server admin key as
the first entry in the channel's ratchet keychain. The server keeps access
control (membership, roles) but can no longer read content; moderation moves to
the admin decrypting client-side; a less-trusted host can't snoop channel
content, so servers could run in less controlled environments.

Caveats to work out before committing:

- It doesn't remove trust outright — the host still sees metadata and controls
  key distribution, so the keyserver-MITM concern (DESIGN.md → Trust model)
  returns for channels.
- The admin key becomes load-bearing for moderation, so its lifecycle (device
  swaps, recovery) matters as much as the device secret does.
- Group ratchets are the hard part, but this layers on the existing
  channel/sync machinery rather than replacing it, so it's retrofittable.