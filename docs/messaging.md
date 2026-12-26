# Messaging

Channels, messages, ordering, display handles, and encrypted direct messages
— the system the product is built around. The data-model rationale is in
[DESIGN.md](../DESIGN.md) → Data model; this doc describes what is built.

## Channels

One `channels` table with a type discriminator carries all three kinds:
**text**, **voice**, and **dm** ([server.md](server.md) → tables). A DM is
just a `dm`-kind channel — it reuses the same ordering, sync, and last-read
machinery as a text channel and is separate only as a UI/organization
distinction, not as a second mechanism.

What the client sees is a `ChannelInfo { id, kind, name, peer }`. The `peer`
field names the other participant of a DM channel — the front end needs it to
address the channel (for example, to seal a send to the peer); it is `None`
for every other kind.

Visibility:

- **Text and voice channels** are visible to every connected user.
- **DM channels are listed only for their two participants.** The server's
  channel listing hides a DM channel from anyone who is not one of the pair.
  (Per-channel *visibility* gating beyond this is deferred; the listing
  returns every channel the user may see.)
- `CreateChannel` is gated server-wide by the `MANAGE_CHANNELS` permission.

## Messages and ordering

Message state is tracked per channel, ordered by a **server-assigned
monotonic `position_seq`**; every create/edit/delete also bumps a per-channel
**`revision_seq`** that marks the change. The server is authoritative for
ordering — clients never assign ids — so ordering, history, and catch-up stay
consistent across devices with no conflict resolution.

- **History** pages return folded message content ordered by `position_seq`
  (deleted rows are filtered out).
- **Gap-fill** returns the messages whose `revision_seq` is past the
  client's cursor — new, edited, and deleted (tombstoned) alike — which the
  client applies to its local view by message id. Because the server hands
  back changed *state* rather than individual mutations, applying a change by
  id is idempotent and order-independent, and there is nothing to reconcile.
- **Edits update the row in place** — no version rows — so a perpetually
  edited message is just one row whose `revision_seq` climbs.
- **Deletes are tombstones**, so gap-fill can replay them.

When a client sends a message the server assigns its seq and acks the RPC
(`SendOk`) with it, so the sender can display and cursor-advance on their own
message without waiting for the broadcast; the sender's connection also
receives the `NewMessage` broadcast and dedupes by message id.

## Sync and unread

The server stores a **last-read `position_seq` per user per channel**, so
new-message indicators are correct and consistent across a user's devices.
Clients ACK reads to the server as the user views them (rather than batching
or deferring), so unread state converges promptly. On (re)connect the server
sends a **`SyncSummary`** — the latest seq per visible channel plus the
user's last-read seq per channel — and the client hydrates recent history
lazily, when a channel is selected, rather than for every channel up front.

## Display handles

Users carry a per-server **display handle** — a name clients show for that
user there. Handles need not be unique: a handle is a display name, not an
identifier.

- `SetHandle` is validated server-side (non-empty after trimming, at most 32
  characters, no control characters) and, on success, broadcast as
  `Event::HandleChanged`; every connected client re-renders names for that
  user.
- On connect, `HandlesReceived` pushes every user's handle so clients can
  render names without fetching each one.
- Users who have not set one fall back to a generated name ("User {id}") in
  the UI.

## Direct messages (E2EE)

DMs are the deliberate E2EE exception ([philosophy.md](philosophy.md) → Trust
model). The scheme, as implemented:

**Keys.** Each user has one **ML-KEM-768** keypair (the "DM key"). The public
half is published to the keyserver (`dm_keys` table) via `PublishDmKey`,
carrying the owner's ML-DSA signature over it; the server stores and serves
it but does not verify the signature (trusted keyserver). The secret half
stays on the user's devices and is shared to newly paired devices through the
pairing exchange ([identity.md](identity.md)).

**Establishing a conversation.** `OpenDm { peer }` finds the existing DM
channel for the pair or creates it; both directions resolve to the same
channel (the `dm_channels` table pairs users canonically). The channel is
participants-only: sends to it are rejected for non-participants.

**Sealing a message.** To send, the sender fetches the recipient's DM key
(`FetchDmKey`), verifies its ML-DSA authentication signature (domain-separated,
so a DM-key signature can't be replayed as any other device-auth signature),
and **encapsulates a shared secret** to it (ML-KEM). That encapsulation — the
*key agreement* — is itself sent as an **ordinary DM message** (a
`KeyAgreement` envelope variant), so it rides the channel's normal history
machinery. Message content is then encrypted with **ChaCha20-Poly1305** under
the agreement's shared secret, with the channel id as associated data, so
ciphertext is bound to its channel.

**Receiving.** The recipient's client recovers the agreement from the
key-agreement message using its DM secret and caches it per channel. DM
messages arriving on the channel are decrypted with the cached agreement; a
device that has not yet seen the agreement passes the message through as
ciphertext until it does. Because agreements ride with the channel history, a
device holding the DM secret can open past messages by recovering the
agreement from history (the client processes history in a first pass for
agreements, then a second for content).

**The sender's echo.** The sender's own device cannot re-derive the
encapsulated secret (decapsulation needs the recipient's secret), so the
sender's client caches the agreement it established under a *send*
agreement, and its own echo — live and in history — opens under that cached
agreement. Key agreements themselves stay hidden from the front end either
way.

**A new device on the sender's side (limitation).** The send agreement is
cached on the device that sent the message. A device paired later — a second
phone, a restored device — did not take part in that encapsulation and cannot
recover it from history, because re-deriving the shared secret needs the
*recipient's* secret, which the sender's devices do not hold. A sender's new
device therefore cannot decrypt its own past dm messages. The recipient's side
has no such limit: any of the recipient's devices holds the DM secret and
recovers the agreement from history. Closing this — sharing send agreements
across a user's devices at pairing/sync, or a self-directed key agreement — is
future work; see [roadmap.md](roadmap.md).

**What the server sees.** Ciphertext only, plus channel membership metadata.
The operator can route and store DMs but cannot read them; DM content cannot
be moderated (users block or report the *person*).

**Discovery and delivery.** When one side opens a dm channel, the server
notifies the other with a targeted `DmChannelOpened` event, so the channel
appears in the recipient's list live (no refresh); the recipient's client
tracks the channel and decrypts messages as they arrive. Dm message events
(`NewMessage`/`Deleted`) are likewise routed only to the two participants —
the global broadcast that carries public events would otherwise leak dm
metadata to every subscriber. The opener already learns of the channel through
the `OpenDm` response, so only the peer is notified.