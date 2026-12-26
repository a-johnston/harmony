# Voice

The voice channel experience: a browser-native WebRTC peer mesh behind the
voice panel, with the server relaying only signaling. The design rationale
(why p2p mesh, why not a relay) is in [DESIGN.md](../DESIGN.md) → Voice and
video; this doc describes what is built and why it is shaped this way.

## Status

**Voice is implemented for the web target only.** The browser provides
WebRTC natively (via `web-sys`), and the mesh runs entirely in the page. The
desktop target has no webview-provided WebRTC yet, so the desktop pool
exposes no-op voice methods and `start_voice` reports that voice is web-only
for now. **Video is not implemented** — it is planned work
([roadmap.md](roadmap.md)); the mesh below is the foundation it would extend.

The earlier native `webrtc-rs` exploration (the `media` crate) validated the
p2p approach but is dormant: its crypto backends do not support
wasm32-unknown-unknown, so it cannot back the web path, and the browser-native
mesh superseded it.

## The mesh

One `RtcPeerConnection` **per peer** in the voice channel — a mesh, not a
relay. Voice channels stay small in practice, so a mesh's scaling limits and
the host-uplink concern do not bind, and p2p avoids running an audio relay.
Each connection:

- carries the local **microphone track** (`getUserMedia`, captured once per
  session when the join is confirmed),
- uses **STUN only** (`stun:stun.l.google.com:19302`) for server-reflexive
  candidates; **TURN is the hard-NAT fallback and is deferred**,
- attaches a per-peer playback element: a hidden `<audio class="voice-peer-audio">`
  appended to the document, with `srcObject` set when the first remote track
  arrives. A per-peer element (rather than one shared element) keeps playback
  JS-inspectable and is the hook for a future per-peer mute control.

**Glare.** When both sides add each other at once, both would offer — the
deterministic rule is **the lower user id creates the offer**, so exactly one
side offers and the other answers.

## Signaling

SDP and trickle-ICE candidates travel over the server's signal relay
(`Frame::Signal` / `SignalFrom`, `SignalPayload::{Sdp, IceCandidate}`), which
routes them **only to the addressed peer** — signaling reveals network
topology, so it never rides the global event bus ([server.md](server.md) →
Voice membership). The server treats the payload as opaque; the typed shape
lives in `protocol` so the wire contract is self-documenting and independent
of any one WebRTC implementation's types.

## The callback-SDP design (the important part)

The SDP negotiation — `createOffer` → `setLocalDescription` → emit, and its
answer counterpart — is chained entirely through WebRTC's **legacy callback
API** (`createOffer(ok, fail)`, `setLocalDescription(desc, ok, fail)`, …),
running in JS-land callbacks rather than awaited Rust futures.

This is not a style choice; it is a workaround for a real trap. The obvious
Rust shape — `JsFuture::from(pc.create_offer()).await` from the task driving
the session — **stalls**: the promise resolves (verified directly in page
JS), but the Rust continuation never runs, because the wasm task queue under
dioxus-web does not reliably re-poll futures parked on WebRTC promises. UI
activity does not unstick it. The legacy callback variants fire **directly on
the JS event loop**, sidestepping the executor entirely: the callback body
makes the next synchronous WebRTC call and emits the signal, with no Rust
task wake involved anywhere in the chain.

Consequences worth knowing:

- The whole SDP flow is **synchronous** from Rust's point of view: pool voice
  methods (`voice_member_joined`, `route_voice_signal`) and the session's
  `offer_for` / `start_offers` / `handle_signal` are plain functions.
- Callback closures are leaked with `forget` — bounded (one set per
  negotiation) and freed when the page goes away. Event handlers
  (`ontrack`, `onicecandidate`, ICE-state) instead hand their JS function to
  the peer connection, which holds the reference, so they die with the
  connection and leak nothing.
- The microphone capture (`getUserMedia`) *is* awaited — it completes fine —
  so the trap is specific to the WebRTC negotiation promises, not to all
  promise awaits.

## Lifecycle and true state

The session lives in the pool, one per joined voice channel per server:

1. **Join is confirmed by the broadcast, not the request.** The voice join
   request is a request like any other; the membership is real only when the
   self `VoiceMemberJoined` broadcast arrives ([server.md](server.md) → Voice
   membership). Only then does the app start the session (mic capture, member
   fetch, mesh setup, offers). A `RequestFailed` drops the spinner and shows
   the reason; the joiner's own `VoiceMemberLeft` confirms a leave.
2. **Members fold in live.** A `VoiceMemberJoined` broadcast adds a peer
   connection (and an offer if this side owns it); `VoiceMemberLeft` removes
   it. Joining a second voice channel auto-leaves the first.
3. **Signals route in.** `SignalReceived` events go into the session's
   `handle_signal`: an answer completes our offer, an offer gets answered,
   and candidates are added as they trickle in. Signals from unknown peers
   (who left before the signal arrived) are ignored.
4. **Leave tears everything down.** Dropping the session closes every peer
   connection and removes every playback element from the DOM.

## Diagnostics

The mesh has no other observable state from the front end, so key steps and
ICE state changes go to the console: microphone captured, peer mesh set up,
offering / offer sent / answer sent, signal received, track arrived, and ICE
state transitions. Voice failures that do surface in the UI (mic denied,
join rejected) are shown in the voice panel.

## Verification

The path is verified in a real browser (Firefox via playwright) with fake
media devices, against the live server: two sessions join the same voice
channel, the offer/answer/ICE chain completes on both sides
(`ice: Connected`), remote tracks arrive, and the audio elements play; on
leave, the session tears down and the rosters converge on both sides.