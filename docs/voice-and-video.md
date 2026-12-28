# Voice and video

The voice channel experience: a WebRTC peer mesh behind a voice channel, with
the server relaying only signaling. Each target implements the mesh with its
own WebRTC stack — the browser natively (audio and video), the desktop over
webrtc-rs + opus + cpal (audio only). The design rationale (why p2p mesh, why
not a relay) is in [DESIGN.md](../DESIGN.md) → Voice and video; this doc
describes what is built and why it is shaped this way.

## Status

**Voice is implemented for both targets; video is web-only.** The web target
uses browser-native WebRTC (via `web-sys`) and carries microphone and camera;
the desktop target runs `webrtc-rs` negotiation with the `opus` codec and
`cpal` capture/playback — voice only, no camera track yet. Both share one mesh
policy (`VoiceSession`) above a target-neutral `VoiceBackend` trait; the
mechanics live in `voice/web.rs` and `voice/desktop.rs`.

The earlier native `webrtc-rs` exploration (the `media` crate) remains
dormant: its crypto backends do not support wasm32-unknown-unknown, so it
cannot back the web path. The desktop path is a direct webrtc-rs (0.21.5)
integration, not that code.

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

## The desktop target

The desktop has no webview-provided WebRTC, so it carries its own stack:
**webrtc-rs** (0.21.5) negotiates and moves the RTP, the **opus** crate
encodes/decodes, and **cpal** drives the microphone and speaker. The mesh,
glare rule and signal dispatch are the same `VoiceSession` policy; only the
mechanics differ (`voice/desktop.rs`).

Audio crosses thread boundaries through rings, not tasks-per-frame:

- **Capture.** The cpal input callback mixes the device's channels down to
  mono and feeds a mic ring. A tokio task wakes every 20 ms, linearly
  resamples the ring to 48 kHz, encodes one Opus frame per 20 ms of audio and
  writes it to every peer whose offer/answer has settled (the negotiated
  payload type is read back from the sender; until then the peer is skipped).
- **Playback.** Each receiving peer's `on_track` spawns a decode loop:
  `track.poll()` → Opus decode → resample to the speaker's rate → a per-peer
  playback ring. The cpal output callback mixes the rings into the speaker.
  A gap in the RTP sequence numbers triggers packet-loss concealment (a
  comfort frame per lost packet, capped) in the decode loop.
- **Device rates.** Opus runs at 48 kHz; devices commonly run at 44.1 kHz, so
  both directions linearly resample at the device boundary (voice-grade MVP —
  a proper source converter can replace it behind the same interface).

**Signaling order.** webrtc-rs trickles ICE candidates from its own tasks, so
candidates gathered before the SDP has been signalled are held at a per-peer
gate and released after it. The server relays in arrival order, so the peer
must never see a candidate for a connection it does not know about yet. (The
web backend gets the same ordering from the browser's own gathering.)

Diagnostics go to **stderr** (connection state changes, negotiation and codec
failures) — a voice failure is otherwise silent.

**Microphone permission.** macOS gates the microphone per responsible
process, and a denied permission yields silence at the full rate with no
error. The session checks `AVCaptureDevice` authorization before opening
capture: a denied or restricted permission fails with a message pointing at
System Settings → Privacy & Security → Microphone; when undecided, opening
capture triggers the system prompt. Only macOS has TCC; other targets
proceed unchecked.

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
4. **Leave tears everything down.** The session's `shutdown` closes every
   peer connection and stops local media: the web backend also removes every
   tile and the grid container from the DOM; the desktop backend stops the
   capture/playback streams and the capture task.

## Diagnostics

The mesh has no other observable state from the front end, so key steps and
ICE state changes go to the console: capture ready (with the video flag), peer
mesh set up, offering / offer sent / answer sent, signal received, track
arrived, camera on/off, and ICE state transitions. Failures that do surface in
the UI (mic or camera denied, join rejected) are shown in the voice panel. On
desktop the equivalent events (connection state changes, negotiation and codec
failures) go to stderr.

## Verification

The web path is verified in a real browser (Firefox via playwright) with fake
media devices, against the live server: two sessions join the same voice
channel, the offer/answer/ICE chain completes on both sides
(`ice: Connected`), remote audio and video tracks arrive and play
(`videoWidth > 0`), the self-view shows the local camera, the camera toggle
flips the track's `enabled` flag without renegotiation, and on leave the tiles
and grid tear down and the rosters converge on both sides.

The desktop codec + negotiation pipeline was proven end-to-end in a standalone
spike (two webrtc-rs peers, real Opus frames, zero loss over the wire); in the
app, the gate covers compile and tests. Two desktop clients hearing each other
is still pending acceptance: the app loads one persisted device identity, so
two instances on one machine are the same user — acceptance needs two machines
(or two identities).

## Refinements not yet done

- **Desktop voice is audio-only** — no camera track yet (`has_video()` is
  false and the camera toggle is inert); desktop video follows the
  bridged-video work.
- **Linear resampling** at the device-rate boundaries; a proper source
  converter would improve quality on non-48 kHz devices.
- **The f32 stream format is assumed** on desktop — a device that only offers
  integer formats fails to start the session.
- **No echo cancellation or noise suppression** — desktop captures the raw
  microphone stream: playback audible to the mic (earbud or speaker leak) is
  re-sent as delayed copies (reverb/echo), and room noise rides along.
  Voice isolation / noise suppression is a future extension.
- **A Bluetooth headset as both mic and speaker corrupts audio** — opening
  capture flips the BT link to the hands-free profile (8/16 kHz) while the
  session keeps the nominal rate read at startup (cpal exposes no actual
  stream rate), so audio plays at the wrong speed. Use separate input/output
  devices.
- **`playsinline`** is not exposed by web-sys 0.3.107; it matters for
  fullscreen autoplay on mobile Safari. Not needed for the desktop/Firefox
  path verified here.
- **Camera-off shows a static frame**, not an avatar or a black tile with a
  label — peers see the last frame freeze when a camera is disabled.
- **Per-peer mute** (hearing one participant less) is not built; the per-peer
  tile is the hook for it.