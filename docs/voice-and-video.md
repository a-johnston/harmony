# Voice and video

The voice channel experience: a browser-native WebRTC peer mesh behind a voice
channel, carrying audio and video, with the server relaying only signaling.
The design rationale (why p2p mesh, why not a relay) is in
[DESIGN.md](../DESIGN.md) → Voice and video; this doc describes what is built
and why it is shaped this way.

## Status

**Voice and video are implemented for the web target only.** The browser
provides WebRTC natively (via `web-sys`), and the mesh runs entirely in the
page. The desktop target has no webview-provided WebRTC yet, so the desktop
pool exposes no-op voice/video methods and `start_voice` reports that voice is
web-only for now.

The earlier native `webrtc-rs` exploration (the `media` crate) validated the
p2p approach but is dormant: its crypto backends do not support
wasm32-unknown-unknown, so it cannot back the web path, and the browser-native
mesh superseded it.

## The mesh

One `RtcPeerConnection` **per peer** in the voice channel — a mesh, not a
relay. Voice channels stay small in practice, so a mesh's scaling limits and
the host-uplink concern do not bind, and p2p avoids running a media relay. Each
connection carries the local **microphone and camera tracks** and:

- uses **STUN** (`stun:stun.l.google.com:19302`) for server-reflexive
  candidates and folds in any **TURN relays the deployment supplies** — the
  server pushes them on connect and the session adds them to the ICE config,
  so hard-NAT peers relay when STUN alone finds no path (STUN-only when the
  deployment configures no relay),
- attaches a per-peer playback tile (below).

**Capture.** The session captures microphone and camera together
(`getUserMedia({audio, video})`). If the camera is unavailable or denied, it
falls back to audio-only so voice still works without a camera; `has_video()`
reports which happened.

**Playback tiles.** Each peer gets a `<video>` element in a grid, plus a muted
**self-view** tile playing the local capture (muted so it cannot feed back). A
`<video>` element plays both the audio and video tracks of a stream, so one
tile per peer carries sound and picture. The tiles live in a grid container the
session appends to `document.body` and removes on drop — deliberately outside
the front end's DOM, so dioxus reconciliation never races session startup or
wipes the media elements. CSS positions the grid as a fixed overlay above the
draft row.

**Camera toggle.** Flipping the local video track's `enabled` flag stops and
starts frames **without renegotiation** — the track stays negotiated, so peers
see the picture go static rather than the connection tearing down. The pool
exposes `set_video_enabled`; the app's `VoiceState.video_on` (defaulting on,
reset per join) tracks the intent and drives a camera button beside Leave.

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
- The microphone/camera capture (`getUserMedia`) *is* awaited — it completes
  fine — so the trap is specific to the WebRTC negotiation promises, not to
  all promise awaits.

Adding video did not change any of this: the camera track rides the same peer
connections and the same callback-SDP flow as the microphone. That is the
payoff of building voice first.

## Lifecycle and true state

The session lives in the pool, one per joined voice channel per server:

1. **Join is confirmed by the broadcast, not the request.** The voice join
   request is a request like any other; the membership is real only when the
   self `VoiceMemberJoined` broadcast arrives ([server.md](server.md) → Voice
   membership). Only then does the app start the session (capture, member
   fetch, mesh setup, offers). A `RequestFailed` drops the spinner and shows
   the reason; the joiner's own `VoiceMemberLeft` confirms a leave.
2. **Members fold in live.** A `VoiceMemberJoined` broadcast adds a peer
   connection (and an offer if this side owns it); `VoiceMemberLeft` removes
   it and its tile. Joining a second voice channel auto-leaves the first.
3. **Signals route in.** `SignalReceived` events go into the session's
   `handle_signal`: an answer completes our offer, an offer gets answered,
   and candidates are added as they trickle in. Signals from unknown peers
   (who left before the signal arrived) are ignored.
4. **Leave tears everything down.** Dropping the session closes every peer
   connection and removes every tile and the grid container from the DOM.

## Diagnostics

The mesh has no other observable state from the front end, so key steps and
ICE state changes go to the console: capture ready (with the video flag), peer
mesh set up, offering / offer sent / answer sent, signal received, track
arrived, camera on/off, and ICE state transitions. Failures that do surface in
the UI (mic or camera denied, join rejected) are shown in the voice panel.

## Verification

The path is verified in a real browser (Firefox via playwright) with fake
media devices, against the live server: two sessions join the same voice
channel, the offer/answer/ICE chain completes on both sides
(`ice: Connected`), remote audio and video tracks arrive and play
(`videoWidth > 0`), the self-view shows the local camera, the camera toggle
flips the track's `enabled` flag without renegotiation, and on leave the tiles
and grid tear down and the rosters converge on both sides.

## Refinements not yet done

- **`playsinline`** is not exposed by web-sys 0.3.107; it matters for
  fullscreen autoplay on mobile Safari. Not needed for the desktop/Firefox
  path verified here.
- **Camera-off shows a static frame**, not an avatar or a black tile with a
  label — peers see the last frame freeze when a camera is disabled.
- **Per-peer mute** (hearing one participant less) is not built; the per-peer
  tile is the hook for it.