# Harmony docs

Implementation documentation for the Harmony codebase. These docs describe the
system **as it is today** — what is built, verified, and running — not what is
planned. Planned direction lives in [roadmap.md](roadmap.md), and anything
marked there is explicitly *not* part of the current system.

The foundational design document — motivation, trust model, identity scheme,
data model, and protocol sketch — is [DESIGN.md](../DESIGN.md) at the repo
root. The docs below expand it into per-system architecture, accurate to the
current implementation. `PLAN.md` (repo root) is stale: it predates the build
order actually taken and is superseded by [roadmap.md](roadmap.md).

## Reading order

1. [philosophy.md](philosophy.md) — what Harmony is, its goals and non-goals,
   and the trust and crypto stances that shape every design decision.
2. [architecture.md](architecture.md) — the crate graph, the purity/isolation
   rules between crates, and how data flows from wire to UI.
3. Per-system docs, in roughly the order a change touches them:
   - [protocol.md](protocol.md) — the wire envelope, handshake, events, and
     the sync model.
   - [identity.md](identity.md) — device keys, the authorization chain,
     pairing, and recovery.
   - [messaging.md](messaging.md) — channels, messages, ordering, display
     handles, and E2EE direct messages.
   - [server.md](server.md) — the server's structure, permissions, moderation,
     and voice membership.
   - [client-stack.md](client-stack.md) — the pure client core, transports,
     the server pool, and persistence.
   - [voice-and-video.md](voice-and-video.md) — the browser-native WebRTC voice and video mesh.
   - [ui.md](ui.md) — the dioxus front end.

## Conventions

- Present tense, descriptive: a doc states what the code does, never what a
  change "added" or "fixed". Build history lives in git and in the design
  discussion, not here.
- Security-bearing claims are kept honest: trust assumptions and their limits
  are stated where they apply (see philosophy.md → Trust model, and the caveats
  in identity.md and messaging.md).
- Deferred work is marked as such at the point of use, with a pointer to
  roadmap.md, rather than described as if it existed.