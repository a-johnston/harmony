# Identity

How Harmony answers "who is this device, and which devices belong to this
user" without a login service. The design argument lives in
[DESIGN.md](../DESIGN.md) → Devices and users / Device signing scheme; this
doc describes the implemented scheme and its guarantees.

## Device keys

Every device generates an **ML-DSA-44** keypair (FIPS 204, lattice-based,
~128-bit security) at setup. The key signs the auth challenge and every
identity event; the server only ever sees public keys and signatures. The
parameter set is the single point of change in the `crypto` crate — bumping
`MlDsa44` raises the security level without touching the architecture.

A device is associated with at most one user per server, but the same device
can be used across many servers, where it is an unrelated identity on each
(there is no cross-server identity).

## The authorization chain

A user's device authorization is a **hash-chained event log forming a DAG**.
Every event is content-addressed and links to its parent(s) by hash, so
editing, dropping, or reordering any event breaks every descendant's link and
makes a fork point locatable. The event kinds (`harmony-identity`):

- **Genesis** — per-device, emitted at setup before the device is shared with
  any server. It names the device key and the **transfer-key commitment** (the
  public half of a key derived from the device secret — see below). It is an
  *unsigned* trust anchor: there is no earlier key to sign with. It attests
  only to itself.
- **Pairing** — a **merge-commit** that joins two device histories. It carries
  **two parents** (the effective heads of the two chains being joined,
  possibly just two genesis events) and **explicitly names the root device**
  as of that moment. It is **co-signed by both devices**, so the named root is
  non-disputable. Anchored to specific parent hashes, it cannot be re-added
  after a later un-pair: re-pairing would need a new event with different
  parents, and the original signatures will not verify against it.
- **Un-pair** — revokes a device.
- **Root transfer** — moves the root to another device; only the current root
  may sign it.

**Authorization is reachability.** The server folds the log into an
authorization graph (nodes are device keys, an edge where one device
authorized another) and treats the devices **reachable from the root** as the
user's devices. Un-pairing removes a device and isolates anything reachable
only through it — transitive un-pair falls out of reachability, with no
explicit descendant events — and a later edge from the root re-authorizes an
isolated device. Authorization is a property of the *current* graph, not a
one-way blacklist.

**Validity is checked at acceptance time.** An event is accepted only if its
signer was reachable from the root *at the moment the server accepted it*, so
an event from an already-unpaired device is rejected even if it was signed
while the signer was still authorized.

**The server's stored history is authoritative.** Devices pair out-of-band
and sync opportunistically — device-to-device events do not necessarily pass
through any single server — so divergent views are normal. Each device
presents a chain that is a *subset* of the full graph the server tracks. The
server folds the **union** of what it has stored and what a device presents,
so a device cannot hide a revocation or slip in a conflicting event by omitting
what the server already knows.

**Identity is resolved from the presented chain.** A connecting device presents
a chain, and the server resolves the user from that chain's root: the user
whose current root is the presented root. A virtual device paired into several
identities therefore presents one of them per connection and resolves to that
identity, instead of being pinned to whatever user its key connected as before.
When the presented root is not yet any user's root, the connecting device's
associated user is considered — but only if the chain contains the origin
genesis of that user's stored history. That keeps an offline device resolving
to the same user after its identity migrated its root (its stale chain still
descends from that history), while a chain sharing only a fragment of the
history — one naming the connecting device's own key as root — resolves to no
user, which the server reports rather than papering over by creating one (see
Joining a server that does not know you). The
chain is folded against the resolved user's stored history (above), and the
connecting device must be authorized in it. Every event is signature-checked,
so a device cannot pull another user's devices into the chain — each user's
history stays a single identity chain.

### Guarantees and their limits

Hash-chaining gives tamper *detection* with localization: a broken link
locates the fork point. It does **not** give causal ordering (only ancestry),
and it does **not** adjudicate genuinely conflicting valid events — a
tampered root device emitting two mutually-exclusive transfers is the
Byzantine boundary, mitigated operationally (eager sync, sync-failure
warnings), not cryptographically.

## Joining a server that does not know you

Resolution decides *who* a presented chain is; it never decides to *create* a
user. When a connecting device presents an identity that is not any user's
root here (and the origin-gated fallback above does not apply), the server
reports `IdentityUnknown` and waits — a device does not become a user of a
server merely by connecting to it. The client, holding the device's vault,
decides what the unknown identity means, and the user confirms:

- **Join as a new user.** The client sends `RegisterIdentity`; the server
  registers the presented identity and resolves it. This is the explicit,
  per-server consent — the second of two layers. The first is first-run: a
  brand-new device mints its local identity only after the user confirms the
  setup screen, so there is always something to sign and present before a
  server is ever joined.
- **Switch to an identity the server knows.** Before registering, the client
  may send `DiscoverIdentities` carrying its *other* identity chains. The
  server folds each claim and replies `DiscoveryResult` with the roots of the
  identities it already knows, that the connecting device is validly paired
  into, and that have not unpaired the device. The client offers those; choosing
  one re-presents that chain instead, and the connection resolves to the user
  it joins. This is how a device paired into an existing account joins a server
  that already knows that account, rather than minting a duplicate.
- **Cancel.** The client drops the server; nothing was created.

Discovery's reply stays minimal — roots only, never a known member's current
chain or state — so a server reveals nothing about the identities it pairs,
even one it later unpaired. The checks are presence-based: a stored `Unpair`
of the device excludes an identity, but the *absence* of a pairing from the
server's history does not (the anchor may never have synced it), so a freshly
paired device is still discovered.

Registration is idempotent: two devices presenting the same identity (paired
devices joining one server) resolve to the same user whichever registration
arrives first — a `UNIQUE` index on `users.root_device_key` plus
insert-or-relook-up makes the race harmless.

## The device secret and transfer key

Each device carries its own **device secret** — a password or passphrase
entered at setup. It is never stored on the device and never kept in memory
outside a signing or unwrapping operation. Reusing one secret across devices
is the user's choice; the design neither requires nor depends on it. It serves
two purposes:

- **Unwrapping device key material** on devices that cannot store it in a
  system keychain (symmetric decryption of the local key store).
- **Deriving the transfer key**, bound to the device key by **Argon2id** (a
  memory-hard KDF: 19 MiB memory, 2 iterations, parallelism 1 — the OWASP
  baseline). The transfer key's public half is committed in the device's
  genesis, and pairing, un-pair, and root-transfer events are **additionally
  signed by the transfer key** — proving the approver knows the secret, not
  merely controls the device. A thief with an unlocked device has the device
  key but not the secret-derived key, so cannot produce that second
  signature.

This is the weakest part of the design and is treated as such. What it buys:
a thief with a stolen, unlocked device can use the existing session but cannot
pair new devices or migrate the root — the account can be used but not taken.
What it does not buy: a stolen unlocked device remains usable until a
revocation propagates, and a thief who learns the secret has everything.

## Revocation, migration, recovery

- **Revocation.** A device un-pairs another; because authorization is
  reachability, removing a device also isolates anything reachable only
  through it. The root cannot be un-paired, and only the root can move the
  root. The un-pair is pushed to the server as soon as it is signed, so the
  server revokes the unpaired device's live connections and rejects it on any
  later connect; if the push cannot reach the server, the un-pair rides the
  chain the device presents on its next connect. Un-pairing severs the chain
  but does not move root: after A un-pairs from B, A can still connect as its
  user on that server, but B remains root on other servers until root is
  migrated or reassigned.
- **Root migration.** For moving between devices the user still controls (a
  lost phone but the PC in hand, or transferring off a device that will be
  wiped). It is **not** a takeover defense: a thief holding the root device's
  key can sign a transfer indistinguishable from the real root's — the device
  secret is what stops this, since transfers require it. Servers tracking the
  old root switch to the new one the next time either device connects.
- **Account recovery** (all devices lost): an admin manually changes the root
  device for a user, picking from the prior devices the server tracked (the
  skiest option — it requires out-of-band communication and lets the admin
  silently take over — but available through the admin surface and the
  break-glass CLI); a per-user recovery artifact associating the user with a
  new device; or root migration while the user still controls a device.

## Where it lives

- **`identity` (pure):** the event model and the fold. No I/O, no async —
  the security-critical validation kernel, analyzed and tested in isolation.
  The server's key-server silo calls into it; the kernel does not embed the
  fold's storage.
- **`server/src/keyserver.rs`:** the key-server silo — storage and projection
  around the fold. It keeps `pairing_chain` (the raw, append-only event log:
  one row per event, content-addressed, deduplicated per user by
  (`user_id`, `event_hash`) so a genesis shared between identities lives in
  each of their histories, stored as immutable blobs with a format version,
  never re-encoded), and the cached projections: `users.root_device_key` (the
  folded root) and `devices.user_id` (the authorized set), so validation and
  the admin "pick a prior device" query do not re-fold on every connect. **The
  chain is the source of truth; the projections are caches.** The silo is kept
  deliberately apart from the messaging data layer — it is the seam to cut
  when the key server is broken out into its own service.
- **`client-lib`:** device setup and the pairing exchange. `setup_device`
  generates the key, derives the transfer key from the secret, and emits the
  genesis; `PairingSession` runs the out-of-band pairing exchange (offer /
  accept / confirm blobs moved between devices). The offer and accept each carry
  the sender's full identity chain, so both sides verify the peer's history (it
  must fold, match the declared head, and be rooted at the peer's key) and
  assemble the merged history — base chain first, then the joiner's, then the
  co-signed pairing, in the order the fold accepts. The paired device adopts
  that merged chain as what it presents, so it connects and is resolved to the
  user it joined rather than a fresh one.
- **`client-net`:** persistence — the device is stored as a file under
  `~/.harmony/` on desktop, or in `localStorage` on web (base64-encoded;
  localStorage cannot be protected from XSS anyway, so the durable protection
  is the off-device recovery path below), and the server registry alongside
  it.
- **Recovery blobs (`crypto::secret_box`):** the portable export of a device
  — optionally sealed under a passphrase with Argon2id + AEAD — that lets a
  device be restored elsewhere. The client UI exports/imports these; import
  re-identifies live — the client rebuilds every connection with the restored
  device, so no reload is needed.