# UI

The dioxus front end: one codebase serving desktop and web, rendering the
Discord/Slack-style layout — server rail, channel list, message pane — plus
profiles, DMs, recovery, and the voice panel. The layering rules it respects
(never touching frames, keys, or ciphertext) are in
[architecture.md](architecture.md); this doc describes what it renders and
how state flows.

## Shape

A single dioxus 0.7 app (`app`), compiled two ways by Cargo features:

- **Desktop:** native binary (the `desktop` feature), driving the pool over
  tokio channels.
- **Web:** wasm32 build served by trunk (the `web` feature), driving the pool
  over futures-channels.

The platform split is small and confined: a `platform` module (command-channel
types and a best-effort send helper — tokio mpsc on desktop, futures-channel
on web) and two `start_pool` variants. Everything above those lines is
target-agnostic.

## State

Everything the UI renders lives in one `AppState` signal, **keyed by server**
so many deployments show side by side:

- `servers` (registry order), `selected_server`, `selected_channel`
- `channels_by_server` — filled when a server is selected
- `messages_by_channel` — history per (server, channel), extended live by
  server pushes
- `user_id_by_server` — the user id each server assigned this device
- `identity_by_server` — the identity (root + authorized device keys) each
  server confirmed, used to render the "your devices" list
- `identities` — the picker's snapshot: one entry per identity the vault
  hosts (index, local-vs-paired, a root-key hint, whether it is presented)
- `handles_by_server` — display handles, folded from the on-connect
  `HandlesReceived` push and live `HandleChanged` broadcasts
- `voice_by_server` — per server: the joined voice channel, its member list,
  a `joining` flag, and an error string (one active voice channel at a time)
- `status` — the connection/setup status line
- `pairing` — the open pairing wizard's view (role, the blob to copy, the peer
  fingerprint, a hint, and an error), or `None` when it is closed
- `setup_needed` — true until a brand-new device confirms the setup screen and
  mints its local identity; the pool task withholds starting until then
- `join_prompt` — the pending join decision when a server reports an unknown
  identity: which server, and the vault identities it offered to switch to

The pool task mutates the state; the view reads a snapshot each render.

## Commands and events

User intents are `UiCommand`s sent over the platform command channel to the
pool task: `SelectServer`, `SelectChannel`, `Send`, `RefreshChannels`,
`JoinServer`, `SetHandle`, `OpenDm`, `JoinVoice`, `LeaveVoice`, the identity
vault's `SelectIdentity`, `RemoveIdentity`, `ReidentifyDevice`, and
`CreateIdentity`, the join prompt's `ConfirmJoin` and `CancelJoin`, and the
pairing wizard's `PairingStart`, `PairingSubmit`, `PairingProceed`,
`PairingPresent`, and `PairingCancel`. The pool task
owns the pool, applies commands, and folds the merged event stream back into
`AppState` via an async `route_event` (it takes `&mut ServerPool` because
voice membership changes drive pool operations — starting/stopping voice
sessions and routing signals).

**True state reaches the UI the same way it reaches the wire:** a voice join
shows a spinner (`joining`) until the self `VoiceMemberJoined` broadcast
confirms it; a `RequestFailed` drops the spinner and shows the reason; a send
that fails stays visible and marked failed. The UI never renders an assumed
success ([protocol.md](protocol.md) → True state).

## Screens and surfaces

- **Setup screen** — a brand-new device (no vault yet) gets a setup flow instead
  of the main UI: the pool task withholds starting until the user confirms, and
  confirming mints the device's local identity. There is nothing to sign or
  present with before that, so no server can be joined until one exists.
- **Server rail** — the joined servers as initial-name tiles; the selected
  server is highlighted. A "+" opens the join-server flow (name + address →
  registry add → connect; a server that does not know the presented identity
  raises the join prompt before the server is seeded as connected), a key button
  opens device recovery, and a link button opens the pairing wizard.
  With no server joined yet the rail shows only the action buttons and the
  status line invites adding one with "+" — the client seeds no server of its
  own.
- **Join prompt** — when a server reports an unknown identity, a modal asks how
  to proceed: **Join as a new user** (register the presented identity), **Switch
  to ⟨identity⟩** for each other vault identity the server turned out to know
  (discovery), or **Cancel** (drop the server). The server is listed but not
  seeded as connected until the user decides
  ([identity.md](identity.md) → Joining a server that does not know you).
- **Channel list** — the selected server's channels, community channels on
  top and a "Direct messages" section below; DM channels are labeled with
  the peer's display handle ("DM with …"). Selecting a channel loads its
  history and jumps to the bottom.
- **Message pane** — message rows (author display name, time, content) with
  a draft input; the draft clears on send. Clicking an author opens the
  **profile box** (name, user id, and a "Start DM" action for other users),
  which opens or resumes the DM channel and jumps to it.
- **Voice panel** — replaces the message pane when a voice channel is
  selected: a join/leave control and the member list. Joining is confirmed by
  the membership broadcast; errors (mic denied, join rejected) show here.
  See [voice-and-video.md](voice-and-video.md).
- **Settings modal** (⚙) — an "Identities" section on top (the picker: which
  identity is presented; **Present** switches — every connection rebuilds and
  the state re-seeds as the new identity; **Remove** stops hosting a paired
  identity, which stays authorized on the server), then "Appearance" (theme:
  System / Light / Dark, applied immediately and persisted) and "Profile"
  (set this device's display handle on the selected server).
- **Identity recovery modal** (🔑) — export every identity the vault hosts as
  a recovery blob (optionally passphrase-sealed) or import one; import saves
  the vault and re-identifies live — the pool rebuilds every connection with
  the new identities and re-seeds the state, so no reload is needed.
- **Pairing modal** (🔗) — the device-pairing wizard. Pick a role — *add a
  new device* (this device becomes the anchor) or *join an existing account*
  (this device pairs in) — then pass the three blobs (offer → accept →
  confirm) to the other device by copy/paste. Each side shows the peer's
  fingerprint to compare out-of-band. Confirming completes the exchange: the
  joining device's vault grows the paired identity (adopting the merged chain
  and the user's DM keypair) and then offers to **present it now** or **stay on
  the current identity** — staying keeps the paired identity in the vault for
  the picker — while the anchoring device's own identity grows in place
  ([identity.md](identity.md) → pairing).

## Names and labels

Display names resolve through per-server handles with a generated fallback:
a user with a handle shows it; otherwise "User {id}". DM channel labels use
the peer's handle ("DM with {handle}", falling back to "DM with user {id}").
Handles need not be unique — they are display names, not identifiers
([messaging.md](messaging.md) → Display handles).

## Theming

Hand-rolled CSS (no framework): a `:root` dark palette with a
`prefers-color-scheme: light` override for the System default. The settings
modal's Appearance section forces Light or Dark; the choice is persisted (the
settings store) and carried on the app root as `data-theme`, which CSS uses to
override the palette. Layout is plain CSS grid/flex; the per-peer video tiles
are styled into a grid ([voice-and-video.md](voice-and-video.md)).

## Verification

The UI is verified in a real browser (Firefox via playwright) against the
live server and the trunk-served wasm build: multi-server switching, channel
messaging, handles, DM round-trips (including the E2EE path at rest), the
voice panel's join/leave/member flows, the recovery modals, the first-run setup
screen, the join prompt (join-as-new and switch-to-a-known-identity), and the
pairing wizard's offer/accept/confirm exchange with its present-or-stay
choice. Two operating
notes learned the hard way: trunk must be launched from `app/` (from the
workspace root it fails to find the target crate), and dioxus buttons need
playwright's native click — an injected `element.click()` does not reliably
trigger the handler.