//! Harmony front end: a thin dioxus shell over `harmony-client-net` /
//! `harmony-client-lib`. All protocol and connection logic lives in those
//! crates; this file only renders state and routes UI commands to the
//! background pool task.
//!
//! One codebase, two targets (PLAN.md -> "dioxus (desktop + web/WASM), sharing
//! one codebase"): the `desktop` feature builds a native app on
//! [`DesktopConnection`](harmony_client_net::DesktopConnection) (tokio), the
//! `web` feature builds a browser app on [`WebConnection`](harmony_client_net::WebConnection) (wasm).
//! Both are driven through the same [`ServerPool`](harmony_client_net::ServerPool), so the UI is
//! shared; only the pool bootstrap and the select/channel primitives are cfg'd,
//! because the targets run on different executors (tokio's multi-thread runtime
//! vs the wasm single-thread executor, which has no `tokio::select!`).
//!
//! The client joins many independent servers (DESIGN.md): one device hosts
//! several identities and presents one at a time, so on each joined server it
//! is a single — possibly different — *unrelated* user. [`ServerPool`] holds an
//! always-on connection to each joined server and merges their server pushes
//! into one stream tagged by server; this shell keeps channels and messages per
//! server and renders the server list -> channel list -> message pane.

use base64::{engine::general_purpose, Engine as _};
use dioxus::prelude::*;
use harmony_client_lib::{
    ConnectionEvent, IdentityInfo, IdentityVault, PairingSession, RootChoice,
};
use harmony_client_net::{
    load_settings, load_vault, save_registry, save_settings, save_vault, JoinedServer,
    ServerEntryId, ServerPool, ServerRegistry, Settings, Theme,
};
use harmony_protocol::{ChannelId, ChannelInfo, ChannelKind, IdentityEvent, Message, UserId};
use std::collections::HashMap;

/// The device secret for this dev client. It only seeds the transfer-key
/// derivation; the device's *signing* identity — and therefore the user id each
/// server assigns — comes from the persisted device (so a reload reuses the
/// same identity on every server instead of minting new users).
const DEVICE_SECRET: &[u8] = b"harmony dev client secret";

/// A command from the UI to the background pool task. The task owns the pool,
/// so every action that touches it is routed here.
enum UiCommand {
    /// Switch to a server: load its channel list.
    SelectServer(ServerEntryId),
    /// Switch to a channel within the selected server: load its history.
    SelectChannel(ChannelId),
    /// Send `text` to a channel of the selected server.
    Send(ChannelId, String),
    /// Re-read the selected server's channel list.
    RefreshChannels,
    /// Join a new server by name + address: add it to the registry, connect,
    /// and select it.
    JoinServer(String, String),
    /// Set this device's display handle on the selected server.
    SetHandle(String),
    /// Open (or resume) the DM channel with `peer` on the selected server and
    /// jump to it.
    OpenDm(UserId),
    /// Un-pair the device with public key `target` from this user's identity on
    /// the selected server. The event is signed + recorded locally, then pushed
    /// for the live revocation; the unpaired device is dropped and can no longer
    /// reconnect.
    UnpairDevice(Vec<u8>),
    /// Join the voice channel `ch` on the selected server. Membership is
    /// confirmed by the `VoiceMemberJoined` push, not by this command.
    JoinVoice(ChannelId),
    /// Leave the voice channel currently joined on the selected server.
    LeaveVoice,
    /// Toggle the local camera on the selected server's voice session (the
    /// track stays negotiated; this only stops/starts frames).
    ToggleVideo,
    /// Apply a newly imported recovery vault live: rebuild every connection
    /// with the stored identities instead of waiting for a reload.
    ReidentifyDevice,
    /// Present a different identity: select it, persist, and rebuild every
    /// connection so each server sees the new identity.
    SelectIdentity(usize),
    /// Stop hosting a paired identity (the local identity cannot be removed).
    /// The identity stays authorized on the server; this only drops it from
    /// the vault. Rebuilds the connections if it was the presented identity.
    RemoveIdentity(usize),
    /// First run: create this device's local identity (the setup process).
    /// There is nothing to sign or share with until it exists.
    CreateIdentity,
    /// Join a server whose connection came back identity-unknown: register the
    /// presented identity there — the user's explicit consent to join.
    ConfirmJoin(ServerEntryId),
    /// Abandon a join the server does not recognise: drop the server again.
    CancelJoin(ServerEntryId),
    /// Start the pairing wizard. `true` runs this device as the joiner (the new
    /// device being added); `false` runs it as the anchor (the device already in
    /// the history). The pool task owns the exchange session.
    PairingStart(bool),
    /// Submit a blob pasted from the counterparty — the offer, accept, or
    /// confirm the wizard is currently expecting.
    PairingSubmit(String),
    /// Confirm the displayed fingerprint and advance the wizard: produce the
    /// next blob, or finish the pairing.
    PairingProceed,
    /// Abandon the pairing wizard.
    PairingCancel,
    /// Present the identity the joiner just paired (the Q3 choice): select it
    /// and rebuild the connections so the switch is live.
    PairingPresent(usize),
}

fn channel_label(ch: &ChannelInfo, handles: &HashMap<UserId, String>) -> String {
    match ch.kind {
        // A dm channel is labelled with its peer's handle when known.
        ChannelKind::Dm => match ch.peer {
            Some(peer) => match handles.get(&peer) {
                Some(h) => format!("DM with {h}"),
                None => format!("DM with user {peer}"),
            },
            None => format!("dm #{}", ch.id),
        },
        ChannelKind::Text | ChannelKind::Voice => {
            ch.name.clone().unwrap_or_else(|| "(unnamed)".to_string())
        }
    }
}

/// A deterministic avatar hue per user, spread by the golden angle so nearby
/// ids do not collide on the same color.
fn avatar_hue(author: UserId) -> u32 {
    (author as u32 * 137) % 360
}

/// `created_at` is unix milliseconds; render a compact UTC HH:MM. Local-time
/// formatting is a later polish (it would need a date dependency); this needs
/// none.
fn message_time(created_at_ms: i64) -> String {
    let secs = created_at_ms.div_euclid(1000);
    let hours = secs.div_euclid(3600) % 24;
    let minutes = secs.div_euclid(60) % 60;
    format!("{hours:02}:{minutes:02}")
}

/// A display name: the user's handle on this server if they set one, else the
/// stable "User N" stand-in (the server identifies users by device key, not by
/// name).
fn display_name(author: UserId, handles: &HashMap<UserId, String>) -> String {
    handles
        .get(&author)
        .cloned()
        .unwrap_or_else(|| format!("User {author}"))
}

/// Up to two letters for a server's rail icon (first letter of each of the
/// first two words), so the server list reads as icons rather than full names.
fn server_initials(name: &str) -> String {
    let mut initials = String::new();
    for word in name.split_whitespace() {
        if let Some(c) = word.chars().next() {
            initials.push(c.to_uppercase().next().unwrap_or(c));
        }
        if initials.chars().count() >= 2 {
            break;
        }
    }
    if initials.is_empty() {
        initials.push('?');
    }
    initials
}

/// Export the stored identities as a base64 recovery blob. An empty passphrase
/// exports the vault bytes in the clear; any other passphrase seals them
/// (Argon2id + AEAD) so the blob carries no key material.
fn export_recovery_blob(passphrase: &str) -> anyhow::Result<String> {
    let pass = if passphrase.is_empty() {
        None
    } else {
        Some(passphrase.as_bytes())
    };
    let vault = load_vault()?.ok_or_else(|| anyhow::anyhow!("no vault stored yet"))?;
    let blob = vault.to_recovery_blob(pass)?;
    Ok(general_purpose::STANDARD.encode(blob))
}

/// Import a base64 recovery blob into the vault store, replacing whatever was
/// stored. This only persists the vault; applying it is the caller's job — the
/// UI sends [`UiCommand::ReidentifyDevice`], which rebuilds every connection
/// with the new identities live.
fn import_recovery_blob(blob_b64: &str, passphrase: &str) -> anyhow::Result<()> {
    let pass = if passphrase.is_empty() {
        None
    } else {
        Some(passphrase.as_bytes())
    };
    let blob = general_purpose::STANDARD
        .decode(blob_b64.trim().as_bytes())
        .map_err(|e| anyhow::anyhow!("blob is not valid base64: {e}"))?;
    let vault = IdentityVault::from_recovery_blob(&blob, pass)?;
    save_vault(&vault)
}

/// One server's voice state: the channel joined (if any), its member list,
/// the join spinner flag, a join-failure reason, and whether the local camera
/// is streaming. Membership is server-owned true state: the join spinner drops
/// when the self `VoiceMemberJoined` broadcast arrives, and a rejected join
/// surfaces its reason here.
#[derive(Clone)]
struct VoiceState {
    channel: Option<ChannelId>,
    members: Vec<UserId>,
    joining: bool,
    error: String,
    /// Whether the local camera is streaming. Defaults on: a session captures
    /// the camera when it starts, and the camera button flips this (and the
    /// track's `enabled` flag) from here.
    video_on: bool,
}

impl Default for VoiceState {
    fn default() -> Self {
        Self {
            channel: None,
            members: Vec::new(),
            joining: false,
            error: String::new(),
            video_on: true,
        }
    }
}

/// Everything the UI renders, keyed by server so many deployments show side by
/// side. The pool task mutates it; `app` reads a snapshot each render.
#[derive(Clone, Default)]
struct AppState {
    /// The joined servers, in registry order (the server list).
    servers: Vec<JoinedServer>,
    selected_server: Option<ServerEntryId>,
    selected_channel: Option<ChannelId>,
    /// Channel list per server, filled when a server is selected.
    channels_by_server: HashMap<ServerEntryId, Vec<ChannelInfo>>,
    /// Message history per (server, channel), filled when a channel is selected
    /// and extended live by server pushes.
    messages_by_channel: HashMap<(ServerEntryId, ChannelId), Vec<Message>>,
    /// The user id each server assigned this device.
    user_id_by_server: HashMap<ServerEntryId, UserId>,
    /// The identity (root + authorized device keys) each server confirmed for
    /// this device, used to render the "your devices" list.
    identity_by_server: HashMap<ServerEntryId, IdentityInfo>,
    /// The identities the device hosts, for the picker: one summary per vault
    /// entry, refreshed whenever the vault or the selection changes.
    identities: Vec<IdentitySummary>,
    /// This device's public key, so the devices list can mark (and exclude from
    /// un-pairing) the device currently in use.
    self_device_key: Vec<u8>,
    /// Display handles per server (user id -> handle), folded from the
    /// on-connect `HandlesReceived` push and live `HandleChanged` broadcasts.
    handles_by_server: HashMap<ServerEntryId, HashMap<UserId, String>>,
    /// Voice state per server (one active voice channel at a time).
    voice_by_server: HashMap<ServerEntryId, VoiceState>,
    status: String,
    /// The colour theme (from persisted settings). The app root carries it as
    /// `data-theme` so CSS can force the palette.
    theme: Theme,
    /// The pairing wizard's visible state, or `None` when no pairing is in
    /// progress. The pool task (which owns the exchange session) drives it.
    pairing: Option<PairingView>,
    /// First run: no identity exists yet, so the setup screen stands in for
    /// the main UI until the user creates one.
    setup_needed: bool,
    /// The join prompt for a server whose connection came back
    /// identity-unknown, or `None` when no join is pending. The pool task
    /// drives it: discovery fills `known`, the user's choice resolves it.
    join_prompt: Option<JoinPrompt>,
}

/// One identity in the picker's snapshot: enough to label it and route the
/// select / remove commands back to the pool task.
#[derive(Clone)]
struct IdentitySummary {
    /// The identity's index in the vault.
    index: usize,
    /// Local (created on this device) vs paired (picked up via pairing).
    is_local: bool,
    /// The first bytes of the identity's root key, as hex — the picker's
    /// label for a paired identity.
    root_short: String,
    /// Whether this identity is the one presented.
    selected: bool,
}

/// The join prompt for a server whose connection came back identity-unknown:
/// the server does not recognise the presented identity, and the device's
/// other identities that the server knows and that remain validly paired are
/// offered as switches alongside registering a new one.
#[derive(Clone)]
struct JoinPrompt {
    server_id: ServerEntryId,
    server_name: String,
    /// The vault identities the server knows, as (vault index, short root
    /// label) — each offered as a switch.
    known: Vec<(usize, String)>,
}

/// The pairing wizard's visible state. The pool task owns the exchange session
/// and renders its progress into this; the modal reads it. Its presence in
/// `AppState.pairing` means a pairing is in progress.
#[derive(Clone)]
struct PairingView {
    /// True when this device is the joiner (the new device being added); false
    /// for the anchor (the device already in the history).
    is_joiner: bool,
    /// The blob to copy to the counterparty (offer / accept / confirm).
    out_blob: String,
    /// The counterparty fingerprint to confirm out-of-band before proceeding.
    fingerprint: String,
    /// The instruction for the current step.
    hint: String,
    /// A failure reason.
    error: String,
    /// Whether this device finished the exchange and adopted the merged
    /// identity (the counterparty may still have a blob to copy).
    done: bool,
    /// For the joiner: the vault index of the identity it just paired, awaiting
    /// the present-or-stay choice. None for the anchor (its identity grows in
    /// place) and until the exchange completes.
    paired_index: Option<usize>,
}

/// The pool task's half of the pairing wizard: the exchange session (which owns
/// its device) plus the two things the session does not expose — the role, for
/// routing the UI's commands, and whether the anchor has already sent its
/// accept, so the next paste is the confirm rather than the offer.
struct PairingFlow {
    is_joiner: bool,
    session: PairingSession,
    accept_sent: bool,
}

/// The command channel + send helper, per target. The UI holds the sender (in a
/// signal) and the pool task owns the receiver; both targets use the same
/// shape, only the channel implementation differs (tokio vs futures-channel).
#[cfg(feature = "desktop")]
mod platform {
    use super::UiCommand;
    use tokio::sync::mpsc;

    pub type CmdSender = mpsc::Sender<UiCommand>;
    pub type CmdReceiver = mpsc::Receiver<UiCommand>;

    pub fn channel() -> (CmdSender, CmdReceiver) {
        mpsc::channel(64)
    }

    /// Best-effort send from a UI event handler: the channel is only full if the
    /// pool task is wedged, in which case dropping the command is the
    /// least-surprising behaviour for a dev shell.
    pub fn send(tx: &CmdSender, cmd: UiCommand) {
        let _ = tx.try_send(cmd);
    }
}

#[cfg(feature = "web")]
mod platform {
    use super::UiCommand;
    use futures_channel::mpsc;

    pub type CmdSender = mpsc::UnboundedSender<UiCommand>;
    pub type CmdReceiver = mpsc::UnboundedReceiver<UiCommand>;

    pub fn channel() -> (CmdSender, CmdReceiver) {
        mpsc::unbounded()
    }

    pub fn send(tx: &CmdSender, cmd: UiCommand) {
        let _ = tx.unbounded_send(cmd);
    }
}

/// Load-or-create the device, load-or-seed the registry, connect the pool to
/// every server, and seed the UI state. Returns `None` (having set `status`) if
/// anything upstream failed, so the caller can stop.
async fn bootstrap(
    state: &mut Signal<AppState>,
) -> Option<(ServerPool, ServerRegistry, IdentityVault)> {
    use harmony_client_net::{load_or_create_vault, load_registry};
    let vault = match load_or_create_vault(DEVICE_SECRET) {
        Ok(v) => v,
        Err(e) => {
            state.write().status = format!("vault load failed: {e}");
            return None;
        }
    };
    let registry = match load_registry() {
        Ok(r) => r,
        Err(e) => {
            state.write().status = format!("registry load failed: {e}");
            return None;
        }
    };
    // Settings are non-critical: a storage hiccup falls back to defaults.
    let settings = load_settings().unwrap_or_default();
    let mut pool = match ServerPool::connect_all(&registry, vault.selected().clone()).await {
        Ok(p) => p,
        Err(e) => {
            state.write().status = format!("connect failed: {e}");
            return None;
        }
    };
    state.write().theme = settings.theme;
    seed_state(&pool, &registry, &vault, state).await;
    state.write().self_device_key = vault.selected().public_key().clone();
    // An existing server whose identity this server no longer knows raises the
    // join prompt (rare: a reset or migrated server).
    prompt_if_unknown(&mut pool, &registry, &vault, state).await;
    Some((pool, registry, vault))
}

/// Seed the UI state from a freshly connected pool: the server list, status,
/// selected server, each server's assigned user id, and the selected server's
/// channels. The per-identity state (channels, messages, handles, voice, user
/// ids) is cleared first so a re-identity leaves no trace of the previous
/// identity; the theme is a user preference, not identity, and is left
/// untouched. Used at bootstrap and after a live re-identity.
async fn seed_state(
    pool: &ServerPool,
    registry: &ServerRegistry,
    vault: &IdentityVault,
    state: &mut Signal<AppState>,
) {
    {
        let mut st = state.write();
        st.servers = registry.list().to_vec();
        // An empty registry means no servers yet: invite adding one rather
        // than claim a connection that does not exist.
        st.status = if registry.list().is_empty() {
            "no servers yet — add one with +".to_string()
        } else {
            "connected".into()
        };
        st.selected_server = registry.list().first().map(|s| s.id);
        st.channels_by_server.clear();
        st.messages_by_channel.clear();
        st.handles_by_server.clear();
        st.voice_by_server.clear();
        st.user_id_by_server.clear();
        st.identity_by_server.clear();
    }
    refresh_identities(vault, state);
    for srv in registry.list() {
        if let Some(uid) = pool.user_id(srv.id) {
            state.write().user_id_by_server.insert(srv.id, uid);
        }
        if let Some(conn) = pool.conn(srv.id) {
            // Only a confirmed identity seeds the per-server state; an unknown
            // one is still negotiating (the join prompt resolves it).
            if let Some(identity) = conn.identity() {
                state
                    .write()
                    .identity_by_server
                    .insert(srv.id, identity.clone());
            }
        }
    }
    // Load the selected server's channels up front.
    let selected = state.read().selected_server;
    if let Some(sid) = selected {
        if let Some(conn) = pool.conn(sid) {
            if let Ok(chs) = conn.list_channels().await {
                state.write().channels_by_server.insert(sid, chs);
            }
        }
    }
}

/// Refresh the picker's identity snapshot from the vault: one summary per
/// entry, marking which is presented.
fn refresh_identities(vault: &IdentityVault, state: &mut Signal<AppState>) {
    let selected = vault.selected_index();
    state.write().identities = vault
        .entries()
        .iter()
        .enumerate()
        .map(|(index, entry)| IdentitySummary {
            index,
            is_local: entry.is_local(),
            root_short: entry
                .root()
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect(),
            selected: index == selected,
        })
        .collect();
}

/// Rebuild every connection from the vault's presented identity and re-seed
/// the UI state. Returns the new pool, or `None` (with the status set) if the
/// reconnect failed.
async fn rebuild_pool(
    vault: &IdentityVault,
    registry: &ServerRegistry,
    state: &mut Signal<AppState>,
) -> Option<ServerPool> {
    let new_pool = match ServerPool::connect_all(registry, vault.selected().clone()).await {
        Ok(p) => p,
        Err(e) => {
            state.write().status = format!("reconnect failed: {e}");
            return None;
        }
    };
    seed_state(&new_pool, registry, vault, state).await;
    Some(new_pool)
}

/// Apply a newly imported vault live: reload it from storage, rebuild every
/// connection with the presented identity, and re-seed the UI state. Returns
/// the new pool and vault for the pool task to take ownership of, or `None`
/// (with the status set) if the reload or reconnect failed.
async fn reload_vault(
    registry: &ServerRegistry,
    state: &mut Signal<AppState>,
) -> Option<(ServerPool, IdentityVault)> {
    let vault = match load_vault() {
        Ok(Some(v)) => v,
        Ok(None) => {
            state.write().status = "re-identify failed: no stored vault".into();
            return None;
        }
        Err(e) => {
            state.write().status = format!("re-identify failed: {e}");
            return None;
        }
    };
    let new_pool = match rebuild_pool(&vault, registry, state).await {
        Some(p) => p,
        None => return None,
    };
    state.write().status = "identities imported — re-identified".into();
    Some((new_pool, vault))
}

/// Lowercase hex, for rendering a fingerprint for out-of-band comparison.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Record a failure reason on the visible pairing wizard.
fn set_pairing_err(state: &mut Signal<AppState>, msg: String) {
    if let Some(v) = state.write().pairing.as_mut() {
        v.error = msg;
    }
}

/// Start the pairing wizard: open an exchange session over a clone of this
/// device's local identity. The joiner immediately produces its offer; the
/// anchor waits for the joiner's.
fn pairing_start(
    is_joiner: bool,
    pairing: &mut Option<PairingFlow>,
    vault: &IdentityVault,
    state: &mut Signal<AppState>,
) {
    // The exchange always runs over the device's own identity: a pairing
    // extends the identity rooted at the device's key, whatever else the
    // vault hosts.
    let device = vault.local().device().clone();
    let session = if is_joiner {
        PairingSession::joiner(device)
    } else {
        PairingSession::anchor(device, RootChoice::Anchor)
    };
    let mut flow = PairingFlow {
        is_joiner,
        session,
        accept_sent: false,
    };
    let mut view = PairingView {
        is_joiner,
        out_blob: String::new(),
        fingerprint: String::new(),
        hint: String::new(),
        error: String::new(),
        done: false,
        paired_index: None,
    };
    if is_joiner {
        match flow.session.create_offer() {
            Ok(offer) => {
                view.out_blob = general_purpose::STANDARD.encode(&offer);
                view.hint = "Copy this offer to the device you are pairing with. When it answers, paste its accept below.".into();
            }
            Err(e) => view.error = format!("could not create the offer: {e}"),
        }
    } else {
        view.hint = "Paste the offer from the new device.".into();
    }
    *pairing = Some(flow);
    state.write().pairing = Some(view);
}

/// Process a blob the user pasted from the counterparty, advancing the wizard
/// or recording a failure. The anchor's final paste (its confirm) completes the
/// exchange: the joiner's vault grows the paired identity and switches to it,
/// the anchor's own identity adopts the merged chain.
async fn pairing_submit(
    blob: &str,
    pairing: &mut Option<PairingFlow>,
    vault: &mut IdentityVault,
    state: &mut Signal<AppState>,
) {
    let Some(flow) = pairing.as_mut() else {
        return;
    };
    let sealed = match general_purpose::STANDARD.decode(blob.trim().as_bytes()) {
        Ok(b) => b,
        Err(e) => {
            set_pairing_err(state, format!("the pasted blob is not valid base64: {e}"));
            return;
        }
    };
    if flow.is_joiner {
        // The joiner pastes the anchor's Accept.
        match flow.session.process_accept(&sealed) {
            Ok(info) => {
                if let Some(v) = state.write().pairing.as_mut() {
                    v.fingerprint = to_hex(&info.fingerprint);
                    v.out_blob = String::new();
                    v.hint =
                        "Check this fingerprint against the other device. If it matches, continue."
                            .into();
                    v.error = String::new();
                }
            }
            Err(e) => set_pairing_err(state, format!("the accept was rejected: {e}")),
        }
    } else if !flow.accept_sent {
        // The anchor pastes the joiner's Offer.
        match flow.session.process_offer(&sealed) {
            Ok(info) => {
                if let Some(v) = state.write().pairing.as_mut() {
                    v.fingerprint = to_hex(&info.fingerprint);
                    v.out_blob = String::new();
                    v.hint =
                        "Check this fingerprint against the new device. If it matches, continue."
                            .into();
                    v.error = String::new();
                }
            }
            Err(e) => set_pairing_err(state, format!("the offer was rejected: {e}")),
        }
    } else {
        // The anchor pastes the joiner's Confirm — the exchange is complete.
        match flow.session.process_confirm(&sealed) {
            Ok(()) => match finalize(flow, vault, state).await {
                Ok(()) => {
                    if let Some(v) = state.write().pairing.as_mut() {
                        v.hint =
                            "Pairing complete — this identity now includes the new device.".into();
                        // The anchor has nothing left to hand back once it has
                        // processed the confirm — clear the accept it showed.
                        v.out_blob = String::new();
                        v.done = true;
                        v.error = String::new();
                    }
                }
                Err(e) => {
                    set_pairing_err(state, format!("could not adopt the merged identity: {e}"))
                }
            },
            Err(e) => set_pairing_err(state, format!("the confirm was rejected: {e}")),
        }
    }
}

/// Advance the wizard after the user confirms the fingerprint: the joiner
/// produces its confirm (and finishes, adopting the merged identity); the anchor
/// produces its accept.
async fn pairing_proceed(
    pairing: &mut Option<PairingFlow>,
    vault: &mut IdentityVault,
    state: &mut Signal<AppState>,
) {
    let Some(flow) = pairing.as_mut() else {
        return;
    };
    if flow.is_joiner {
        match flow.session.create_confirm() {
            Ok(confirm) => {
                let out = general_purpose::STANDARD.encode(&confirm);
                match finalize(flow, vault, state).await {
                    Ok(()) => {
                        if let Some(v) = state.write().pairing.as_mut() {
                            v.out_blob = out;
                            v.fingerprint = String::new();
                            v.hint = "Pairing complete. Copy this confirm to the other device, \
                                      then choose whether to present the joined identity."
                                .into();
                            v.done = true;
                            v.error = String::new();
                        }
                    }
                    Err(e) => {
                        set_pairing_err(state, format!("could not adopt the merged identity: {e}"))
                    }
                }
            }
            Err(e) => set_pairing_err(state, format!("could not create the confirm: {e}")),
        }
    } else {
        match flow.session.create_accept() {
            Ok(accept) => {
                flow.accept_sent = true;
                if let Some(v) = state.write().pairing.as_mut() {
                    v.out_blob = general_purpose::STANDARD.encode(&accept);
                    v.fingerprint = String::new();
                    v.hint =
                        "Copy this accept to the new device. When it answers, paste its confirm below.".into();
                    v.error = String::new();
                }
            }
            Err(e) => set_pairing_err(state, format!("could not create the accept: {e}")),
        }
    }
}

/// Adopt the merged identity. The joiner's vault grows a paired identity; the
/// wizard then offers to present it now or stay on the current one (that choice
/// is the `PairingPresent` command, not this function). The anchor's own
/// identity grows in place (the merged chain is its presentation, rooted at the
/// anchor's own key), so no new identity and no reconnect — the next connect
/// presents the extended chain.
async fn finalize(
    flow: &PairingFlow,
    vault: &mut IdentityVault,
    state: &mut Signal<AppState>,
) -> Result<(), String> {
    let merged = flow.session.merged_chain().map_err(|e| e.to_string())?;
    if flow.is_joiner {
        let dm = flow.session.enrolled_dm_keypair().cloned();
        let index = vault
            .add_paired(merged, dm)
            .map_err(|e| format!("could not add the paired identity: {e}"))?;
        save_vault(vault).map_err(|e| e.to_string())?;
        // Do not auto-switch: record the paired identity so the wizard can
        // offer to present it (or the user can stay on the current one).
        if let Some(v) = state.write().pairing.as_mut() {
            v.paired_index = Some(index);
        }
    } else {
        vault
            .local_mut()
            .device_mut()
            .set_presentation_chain(merged);
        save_vault(vault).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// If any server's connection came back identity-unknown, claim the vault's
/// other identities (every entry except the presented one), ask the server
/// which of them it knows and that remain validly paired, and raise the join
/// prompt for the first such server. Returns true if a prompt was raised.
async fn prompt_if_unknown(
    pool: &mut ServerPool,
    registry: &ServerRegistry,
    vault: &IdentityVault,
    state: &mut Signal<AppState>,
) -> bool {
    let unknown_id = pool
        .server_ids()
        .find(|sid| pool.conn(*sid).is_some_and(|c| c.is_identity_unknown()));
    let Some(sid) = unknown_id else {
        return false;
    };
    let Some(conn) = pool.conn_mut(sid) else {
        return false;
    };
    // Claim the vault's other identities: the presented one is what the server
    // just rejected, so the claims are the rest.
    let selected_index = vault.selected_index();
    let claims: Vec<Vec<IdentityEvent>> = vault
        .entries()
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != selected_index)
        .map(|(_, entry)| entry.device().identity_chain())
        .collect();
    let known = conn.discover_identities(claims).await.unwrap_or_default();
    // Map each known root back to the vault identity it names, for the switch
    // options.
    let mut known_identities = Vec::new();
    for root in &known {
        if let Some((index, _)) = vault
            .entries()
            .iter()
            .enumerate()
            .find(|(_, entry)| entry.root() == root)
        {
            let short: String = root.iter().take(4).map(|b| format!("{b:02x}")).collect();
            known_identities.push((index, short));
        }
    }
    let server_name = registry
        .get(sid)
        .map(|s| s.name.clone())
        .unwrap_or_default();
    state.write().status = format!("{server_name} does not recognise this identity");
    state.write().join_prompt = Some(JoinPrompt {
        server_id: sid,
        server_name,
        known: known_identities,
    });
    true
}

/// Handle one command from the UI. Shared by the desktop and wasm pool loops:
/// the exchange session, the pool, the registry, the vault, and the state all
/// live here, so pairing, re-identify, and identity switches can rebind what
/// they replace.
async fn dispatch_command(
    cmd: UiCommand,
    pairing: &mut Option<PairingFlow>,
    pool: &mut ServerPool,
    registry: &mut ServerRegistry,
    vault: &mut IdentityVault,
    state: &mut Signal<AppState>,
) {
    match cmd {
        UiCommand::ReidentifyDevice => {
            // A new vault was imported: drop any pairing in flight (its session
            // belongs to the old identities) and rebuild every connection.
            *pairing = None;
            state.write().pairing = None;
            if let Some((new_pool, new_vault)) = reload_vault(registry, state).await {
                state.write().self_device_key = new_vault.selected().public_key().clone();
                *pool = new_pool;
                *vault = new_vault;
            }
        }
        UiCommand::SelectIdentity(index) => {
            // Present a different identity: select, persist, and rebuild every
            // connection so each server sees the new identity.
            if !vault.select(index) {
                return;
            }
            if let Err(e) = save_vault(vault) {
                state.write().status = format!("identity switch failed to persist: {e}");
                return;
            }
            if let Some(new_pool) = rebuild_pool(vault, registry, state).await {
                *pool = new_pool;
                // A switch resolves any pending join prompt: the rebuild
                // reconnects every server with the newly presented identity.
                state.write().join_prompt = None;
                state.write().status = "switched identity".into();
            }
        }
        UiCommand::RemoveIdentity(index) => {
            // Stop hosting a paired identity. The selection may shift; rebuild
            // only when the presented identity changed.
            let was_selected = vault.selected_index() == index;
            if !vault.remove_paired(index) {
                return;
            }
            if let Err(e) = save_vault(vault) {
                state.write().status = format!("identity removal failed to persist: {e}");
                return;
            }
            if was_selected {
                if let Some(new_pool) = rebuild_pool(vault, registry, state).await {
                    *pool = new_pool;
                }
            } else {
                refresh_identities(vault, state);
            }
            state.write().status = "identity removed".into();
        }
        UiCommand::UnpairDevice(target) => {
            // Sign + record the un-pair on the presented identity (advancing
            // the head so a reconnect presents it — the on-reconnect fallback),
            // persist it, then push it to the selected server for the live
            // revocation.
            let event = vault.selected_mut().unpair(target.clone());
            if let Err(e) = save_vault(vault) {
                state.write().status = format!("un-pair failed to persist: {e}");
                return;
            }
            let selected = state.read().selected_server;
            let mut pushed = false;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    pushed = conn.push_identity_event(event).await.is_ok();
                }
            }
            // The server does not push a new IdentityState mid-session, so drop
            // the unpaired key from the local identity view directly.
            if let Some(sid) = selected {
                if let Some(info) = state.write().identity_by_server.get_mut(&sid) {
                    info.authorized.retain(|k| *k != target);
                }
            }
            state.write().status = if pushed {
                "device unpaired".into()
            } else {
                "un-pair failed".into()
            };
        }
        UiCommand::PairingStart(is_joiner) => {
            pairing_start(is_joiner, pairing, vault, state);
        }
        UiCommand::PairingSubmit(blob) => {
            pairing_submit(&blob, pairing, vault, state).await;
        }
        UiCommand::PairingProceed => {
            pairing_proceed(pairing, vault, state).await;
        }
        UiCommand::PairingCancel => {
            *pairing = None;
            state.write().pairing = None;
        }
        UiCommand::PairingPresent(index) => {
            // The joiner chose to present the identity it just paired: select
            // it, persist, and rebuild so the switch is live. Then close the
            // wizard — the choice is made either way.
            if vault.select(index) {
                if let Err(e) = save_vault(vault) {
                    state.write().status = format!("could not persist the switch: {e}");
                } else if let Some(new_pool) = rebuild_pool(vault, registry, state).await {
                    *pool = new_pool;
                    state.write().status = "paired — now presenting the joined identity".into();
                }
            }
            *pairing = None;
            state.write().pairing = None;
        }
        cmd => handle_command(cmd, pool, registry, vault, state).await,
    }
}

/// Fold a server push into the UI state: a new message extends the history of
/// the (server, channel) it arrived in, but only if that channel is loaded; the
/// handle pushes maintain the per-server name map; voice pushes maintain the
/// member list and drive the pool's WebRTC session (the confirmed self-join
/// brings the media up; signals and membership changes route into it).
async fn route_event(
    ev: anyhow::Result<(ServerEntryId, ConnectionEvent)>,
    state: &mut Signal<AppState>,
    pool: &mut ServerPool,
) {
    let Ok((server_id, event)) = ev else { return };
    match event {
        ConnectionEvent::MessageReceived(msg) => {
            let mut st = state.write();
            if let Some(msgs) = st.messages_by_channel.get_mut(&(server_id, msg.channel_id)) {
                msgs.push(msg);
            }
        }
        ConnectionEvent::DmChannelDiscovered { channel_id, peer } => {
            // A dm channel involving this user was opened (by the peer, or by
            // this user from another device): surface it live instead of
            // waiting for a refresh. Added to the server's channel list; the
            // dm section renders it labelled with the peer's handle once known.
            let mut st = state.write();
            if let Some(chs) = st.channels_by_server.get_mut(&server_id) {
                if !chs.iter().any(|c| c.id == channel_id) {
                    chs.push(ChannelInfo {
                        id: channel_id,
                        kind: ChannelKind::Dm,
                        name: None,
                        peer: Some(peer),
                    });
                }
            }
        }
        ConnectionEvent::HandlesReceived { handles } => {
            let mut st = state.write();
            let entry = st.handles_by_server.entry(server_id).or_default();
            for h in handles {
                entry.insert(h.user_id, h.handle);
            }
        }
        ConnectionEvent::TurnServersReceived { servers } => {
            // Store the deployment's TURN relay so this server's voice/video can
            // relay through it when STUN alone finds no path.
            pool.set_turn_servers(server_id, servers);
        }
        ConnectionEvent::HandleChanged { user_id, handle } => {
            state
                .write()
                .handles_by_server
                .entry(server_id)
                .or_default()
                .insert(user_id, handle);
        }
        ConnectionEvent::VoiceMemberJoined {
            user_id,
            channel_id,
        } => {
            let self_id = state.read().user_id_by_server.get(&server_id).copied();
            let confirmed = {
                let mut st = state.write();
                let mut confirmed = false;
                if let Some(v) = st.voice_by_server.get_mut(&server_id) {
                    if v.channel == Some(channel_id) {
                        if !v.members.contains(&user_id) {
                            v.members.push(user_id);
                        }
                        // The joiner's own broadcast is the true state that
                        // drops the spinner (DESIGN.md -> Voice and video) and
                        // brings up the media session.
                        if Some(user_id) == self_id && v.joining {
                            v.joining = false;
                            confirmed = true;
                        }
                    }
                }
                confirmed
            };
            pool.voice_member_joined(server_id, user_id).await;
            if confirmed {
                if let Err(e) = pool.start_voice(server_id, channel_id).await {
                    let mut st = state.write();
                    if let Some(v) = st.voice_by_server.get_mut(&server_id) {
                        v.error = format!("voice failed: {e}");
                    }
                }
            }
        }
        ConnectionEvent::VoiceMemberLeft {
            user_id,
            channel_id,
        } => {
            pool.voice_member_left(server_id, user_id).await;
            let self_id = state.read().user_id_by_server.get(&server_id).copied();
            let mut st = state.write();
            if let Some(v) = st.voice_by_server.get_mut(&server_id) {
                if v.channel == Some(channel_id) {
                    v.members.retain(|m| *m != user_id);
                    if Some(user_id) == self_id {
                        v.channel = None;
                        v.members.clear();
                        v.joining = false;
                    }
                }
            }
        }
        ConnectionEvent::SignalReceived { from, payload, .. } => {
            // SDP/ICE for the voice mesh; the pool routes it into the session.
            pool.route_voice_signal(server_id, from, &payload).await;
        }
        ConnectionEvent::RequestFailed { message, .. } => {
            // A correlated RPC failure normally goes to the call that issued
            // it; the one that surfaces here is a rejected voice join (the
            // join is fire-and-forget). Drop the spinner and show why.
            let mut st = state.write();
            if let Some(v) = st.voice_by_server.get_mut(&server_id) {
                if v.joining {
                    v.joining = false;
                    v.channel = None;
                    v.error = format!("join failed: {message}");
                }
            }
        }
        _ => {}
    }
}

/// Apply one UI command against the pool / registry / device / state. Shared by
/// the desktop and web pool loops so the command logic lives in one place.
async fn handle_command(
    cmd: UiCommand,
    pool: &mut ServerPool,
    registry: &mut ServerRegistry,
    vault: &IdentityVault,
    state: &mut Signal<AppState>,
) {
    match cmd {
        UiCommand::SelectServer(id) => {
            state.write().selected_server = Some(id);
            state.write().selected_channel = None;
            if let Some(conn) = pool.conn(id) {
                if let Ok(chs) = conn.list_channels().await {
                    state.write().channels_by_server.insert(id, chs);
                }
            }
        }
        UiCommand::SelectChannel(ch) => {
            state.write().selected_channel = Some(ch);
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    if let Ok(hist) = conn.fetch_history(ch, 0, 50).await {
                        state.write().messages_by_channel.insert((sid, ch), hist);
                    }
                }
            }
        }
        UiCommand::Send(ch, text) => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                // A dm channel is sealed to its peer (the transport resolves
                // the peer's key); other channels are sent as-is.
                let peer = state
                    .read()
                    .channels_by_server
                    .get(&sid)
                    .and_then(|chs| chs.iter().find(|c| c.id == ch))
                    .and_then(|c| c.peer);
                if let Some(conn) = pool.conn(sid) {
                    let result = match peer {
                        Some(peer) => conn.send_dm(ch, peer, &text).await.map(|_| ()),
                        None => conn.send_message(ch, &text).await.map(|_| ()),
                    };
                    if let Err(e) = result {
                        state.write().status = format!("send failed: {e}");
                    }
                }
            }
        }
        UiCommand::RefreshChannels => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    if let Ok(chs) = conn.list_channels().await {
                        state.write().channels_by_server.insert(sid, chs);
                    }
                }
            }
        }
        UiCommand::JoinServer(name, address) => {
            let id = registry.add(name, address);
            let _ = save_registry(registry);
            let joined = pool
                .connect_one(
                    registry.get(id).expect("just-added entry"),
                    vault.selected(),
                )
                .await;
            match joined {
                Ok(()) => {
                    state.write().servers = registry.list().to_vec();
                    // An identity the server does not know raises the join
                    // prompt instead of seeding the server as connected.
                    let prompted = prompt_if_unknown(pool, registry, vault, state).await;
                    if !prompted {
                        {
                            let mut st = state.write();
                            st.selected_server = Some(id);
                            st.selected_channel = None;
                            st.status = "connected".into();
                            if let Some(uid) = pool.user_id(id) {
                                st.user_id_by_server.insert(id, uid);
                            }
                        }
                        if let Some(conn) = pool.conn(id) {
                            if let Ok(chs) = conn.list_channels().await {
                                state.write().channels_by_server.insert(id, chs);
                            }
                        }
                    }
                }
                Err(e) => {
                    state.write().status = format!("join failed: {e}");
                }
            }
        }
        UiCommand::ConfirmJoin(sid) => {
            // The user consented to join: register the presented identity on
            // this server, then seed the state as connected.
            let mut registered = false;
            if let Some(conn) = pool.conn_mut(sid) {
                registered = conn.register_identity().await.is_ok();
            }
            state.write().join_prompt = None;
            if registered {
                {
                    let mut st = state.write();
                    st.selected_server = Some(sid);
                    st.selected_channel = None;
                    st.status = "connected".into();
                    if let Some(uid) = pool.user_id(sid) {
                        st.user_id_by_server.insert(sid, uid);
                    }
                }
                if let Some(conn) = pool.conn(sid) {
                    if let Some(identity) = conn.identity() {
                        state
                            .write()
                            .identity_by_server
                            .insert(sid, identity.clone());
                    }
                    if let Ok(chs) = conn.list_channels().await {
                        state.write().channels_by_server.insert(sid, chs);
                    }
                    // Publish the DM key now that there is a user to bind it to.
                    let _ = conn.publish_dm_key().await;
                }
            } else {
                state.write().status = "join failed".into();
            }
        }
        UiCommand::CancelJoin(sid) => {
            // Abandon the join: drop the server and its unknown connection.
            registry.remove(sid);
            let _ = save_registry(registry);
            pool.remove_server(sid);
            let mut st = state.write();
            st.join_prompt = None;
            st.servers = registry.list().to_vec();
            st.user_id_by_server.remove(&sid);
            st.identity_by_server.remove(&sid);
            st.channels_by_server.remove(&sid);
            st.handles_by_server.remove(&sid);
            st.voice_by_server.remove(&sid);
            st.messages_by_channel.retain(|(s, _), _| *s != sid);
            if st.selected_server == Some(sid) {
                st.selected_server = registry.list().first().map(|s| s.id);
                st.selected_channel = None;
            }
            st.status = "join cancelled".into();
        }
        UiCommand::SetHandle(handle) => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    match conn.set_handle(&handle).await {
                        Ok(()) => state.write().status = "handle set".into(),
                        Err(e) => state.write().status = format!("handle failed: {e}"),
                    }
                }
            }
        }
        UiCommand::OpenDm(peer) => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    match conn.open_dm(peer).await {
                        Ok(channel_id) => {
                            // Surface the dm channel in the list and jump to it.
                            if let Ok(chs) = conn.list_channels().await {
                                state.write().channels_by_server.insert(sid, chs);
                            }
                            if let Ok(hist) = conn.fetch_history(channel_id, 0, 50).await {
                                state
                                    .write()
                                    .messages_by_channel
                                    .insert((sid, channel_id), hist);
                            }
                            {
                                let mut st = state.write();
                                st.selected_channel = Some(channel_id);
                                st.status = "dm opened".into();
                            }
                        }
                        Err(e) => state.write().status = format!("dm failed: {e}"),
                    }
                }
            }
        }
        UiCommand::JoinVoice(ch) => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                if let Some(conn) = pool.conn(sid) {
                    // One active voice per server: leave a previous channel
                    // before joining the new one.
                    let previous = state
                        .read()
                        .voice_by_server
                        .get(&sid)
                        .and_then(|v| v.channel);
                    if let Some(old) = previous {
                        if old != ch {
                            let _ = conn.voice_leave(old).await;
                        }
                    }
                    {
                        let mut st = state.write();
                        let v = st.voice_by_server.entry(sid).or_default();
                        v.channel = Some(ch);
                        v.members.clear();
                        v.joining = true;
                        v.error.clear();
                        // A fresh session captures the camera on; reset the
                        // toggle to match (it persists in the state otherwise).
                        v.video_on = true;
                    }
                    if let Err(e) = conn.voice_join(ch).await {
                        let mut st = state.write();
                        let v = st.voice_by_server.entry(sid).or_default();
                        v.channel = None;
                        v.joining = false;
                        v.error = format!("join failed: {e}");
                    } else if let Ok(members) = conn.voice_members(ch).await {
                        // The server processes the join before this query, so
                        // the list already includes us; later joins arrive as
                        // broadcasts.
                        let mut st = state.write();
                        let v = st.voice_by_server.entry(sid).or_default();
                        v.members = members;
                    }
                }
            }
        }
        UiCommand::LeaveVoice => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                let current = state
                    .read()
                    .voice_by_server
                    .get(&sid)
                    .and_then(|v| v.channel);
                if let Some(ch) = current {
                    if let Some(conn) = pool.conn(sid) {
                        if let Err(e) = conn.voice_leave(ch).await {
                            state.write().voice_by_server.entry(sid).or_default().error =
                                format!("leave failed: {e}");
                        }
                    }
                    // Clear locally for responsiveness; the self
                    // `VoiceMemberLeft` broadcast is the confirming true state.
                    let mut st = state.write();
                    if let Some(v) = st.voice_by_server.get_mut(&sid) {
                        v.channel = None;
                        v.members.clear();
                        v.joining = false;
                    }
                    // Drop the media session (closing peer connections).
                    pool.stop_voice(sid).await;
                }
            }
        }
        UiCommand::ToggleVideo => {
            let selected = state.read().selected_server;
            if let Some(sid) = selected {
                let new_on = !state
                    .read()
                    .voice_by_server
                    .get(&sid)
                    .map(|v| v.video_on)
                    .unwrap_or(true);
                state
                    .write()
                    .voice_by_server
                    .entry(sid)
                    .or_default()
                    .video_on = new_on;
                pool.set_video_enabled(sid, new_on);
            }
        }
        // Intercepted by the pool task's command loop, which must rebind the
        // owned pool and vault (this function only holds references). Reaching
        // here means that dispatch was bypassed, so there is nothing to do.
        UiCommand::ReidentifyDevice
        | UiCommand::SelectIdentity(_)
        | UiCommand::RemoveIdentity(_) => {}
        // Intercepted by `dispatch_command`, which signs + records the un-pair
        // on the owned device (this function only holds a shared reference).
        // Reaching here means that dispatch was bypassed, so there is nothing
        // to do.
        UiCommand::UnpairDevice(_) => {}
        // Intercepted by `dispatch_command`, which owns the exchange session and
        // the device it mutates. Reaching here means that dispatch was bypassed,
        // so there is nothing to do.
        UiCommand::PairingStart(_)
        | UiCommand::PairingSubmit(_)
        | UiCommand::PairingProceed
        | UiCommand::PairingCancel
        | UiCommand::PairingPresent(_) => {}
        // Consumed by the setup gate (the pool task waits for it before the main
        // loop starts). A stray copy reaching here means nothing to do.
        UiCommand::CreateIdentity => {}
    }
}

/// Connect the pool to every joined server, then drive it from a background
/// task. Desktop flavour: tokio runtime, `tokio::select!`, tokio channel.
#[cfg(feature = "desktop")]
fn start_pool(cmd_rx: platform::CmdReceiver, state: Signal<AppState>) {
    let mut cmd_rx = cmd_rx;
    let mut state = state;

    // dioxus's `spawn` (not `tokio::spawn`): the captured `Signal` is !Send
    // (RefCell-based), and `spawn` runs the future on the current scope's
    // executor without a `Send` bound.
    spawn(async move {
        // First run: no identity exists yet. Show the setup screen and wait
        // for the user to create one — there is nothing to sign or share with
        // until then, so the pool does not start until the identity does.
        if load_vault().ok().flatten().is_none() {
            state.write().setup_needed = true;
            loop {
                match cmd_rx.recv().await {
                    Some(UiCommand::CreateIdentity) => break,
                    Some(_) => continue,
                    None => return,
                }
            }
        }
        let Some((mut pool, mut registry, mut vault)) = bootstrap(&mut state).await else {
            return;
        };
        state.write().setup_needed = false;
        // The pairing wizard's exchange session, held across the UI's commands.
        let mut pairing: Option<PairingFlow> = None;
        loop {
            tokio::select! {
                ev = pool.next_event() => route_event(ev, &mut state, &mut pool).await,
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break };
                    dispatch_command(cmd, &mut pairing, &mut pool, &mut registry, &mut vault, &mut state).await;
                }
            }
        }
    });
}

/// Web flavour: wasm single-thread executor (`spawn` -> spawn_local),
/// `futures_util::select!` (tokio's needs a tokio runtime, which wasm32 lacks),
/// and the futures-channel command stream. Mirrors the desktop loop.
#[cfg(feature = "web")]
fn start_pool(cmd_rx: platform::CmdReceiver, state: Signal<AppState>) {
    use futures_util::{select, FutureExt, StreamExt};
    let mut cmd_rx = cmd_rx;
    let mut state = state;

    // dioxus's `spawn`: no `Send` bound; on wasm it runs on the single-thread
    // executor — the cross-target equivalent of `tokio::spawn`.
    spawn(async move {
        // First run: no identity exists yet. Show the setup screen and wait
        // for the user to create one — there is nothing to sign or share with
        // until then, so the pool does not start until the identity does.
        if load_vault().ok().flatten().is_none() {
            state.write().setup_needed = true;
            loop {
                match cmd_rx.next().await {
                    Some(UiCommand::CreateIdentity) => break,
                    Some(_) => continue,
                    None => return,
                }
            }
        }
        let Some((mut pool, mut registry, mut vault)) = bootstrap(&mut state).await else {
            return;
        };
        state.write().setup_needed = false;
        // The pairing wizard's exchange session, held across the UI's commands.
        let mut pairing: Option<PairingFlow> = None;
        loop {
            // `futures_util::select!` requires each branch future to be a
            // `FusedFuture`, hence the `.fuse()` calls.
            select! {
                ev = pool.next_event().fuse() => route_event(ev, &mut state, &mut pool).await,
                cmd = cmd_rx.next().fuse() => {
                    let Some(cmd) = cmd else { break };
                    dispatch_command(cmd, &mut pairing, &mut pool, &mut registry, &mut vault, &mut state).await;
                }
            }
        }
    });
}

fn app() -> Element {
    let mut state = use_signal(AppState::default);
    let mut draft = use_signal(String::new);
    // Join-server form state: the open flag plus the name / address fields.
    let mut join_open = use_signal(|| false);
    let mut join_name = use_signal(String::new);
    let mut join_address = use_signal(String::new);
    // Device-recovery form state: the open flag, the export / import fields,
    // and the exported blob / error line.
    let mut recovery_open = use_signal(|| false);
    let mut recovery_pass_out = use_signal(String::new);
    let mut recovery_out = use_signal(String::new);
    let mut recovery_in = use_signal(String::new);
    let mut recovery_pass_in = use_signal(String::new);
    let mut recovery_err = use_signal(String::new);
    // Pairing wizard state: the open flag plus the paste field. The wizard's
    // progress lives in `AppState.pairing`, driven by the pool task.
    let mut pairing_open = use_signal(|| false);
    let mut pairing_blob_in = use_signal(String::new);
    // Profile form state: the open flag plus the handle field.
    let mut profile_open = use_signal(|| false);
    let mut profile_handle = use_signal(String::new);
    // Profile panel: the user whose profile is open (set by an author click).
    let mut profile_user = use_signal(|| None::<UserId>);

    // Command channel: the UI sends commands, the pool task owns the pool and
    // executes them. `Signal` is `Copy`, so the sender is readable from any
    // event handler.
    let (cmd_tx, cmd_rx) = platform::channel();
    let cmd_tx = use_signal(|| cmd_tx);

    use_hook(move || {
        start_pool(cmd_rx, state);
    });

    // An owned snapshot for this render (Signal derefs to `Fn() -> T`).
    let st = state();
    let selected_server = st.selected_server;
    // Owned (id, label) pairs: the onclick closures capture a Copy id rather
    // than a reference into this render's snapshot (event handlers must be
    // 'static), and `let` bindings are not allowed inside `rsx!`.
    let servers: Vec<(ServerEntryId, String)> =
        st.servers.iter().map(|s| (s.id, s.name.clone())).collect();
    let selected_server_name: String = selected_server
        .and_then(|sid| servers.iter().find(|(id, _)| *id == sid))
        .map(|(_, name)| name.clone())
        .unwrap_or_default();
    // Owned handle map for the selected server, for name rendering.
    let handles: HashMap<UserId, String> = selected_server
        .and_then(|sid| st.handles_by_server.get(&sid))
        .cloned()
        .unwrap_or_default();
    // The devices the user can un-pair on the selected server (this device's
    // own key excluded), as owned (key, short label) pairs so the un-pair
    // handler can capture an owned key (handlers must be 'static).
    let self_key = st.self_device_key.clone();
    let unpairable: Vec<(Vec<u8>, String)> = selected_server
        .and_then(|sid| st.identity_by_server.get(&sid))
        .cloned()
        .map(|info| {
            info.authorized
                .into_iter()
                .filter(|k| *k != self_key)
                .map(|k| {
                    let short: String = k.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    (k, short)
                })
                .collect()
        })
        .unwrap_or_default();
    // Owned (index, label, selected, is_local) tuples for the identity picker,
    // so the onclick handlers capture owned values (handlers must be 'static).
    let identities: Vec<(usize, String, bool, bool)> = st
        .identities
        .iter()
        .map(|s| {
            let label = if s.is_local {
                "This device".to_string()
            } else {
                format!("Paired \u{b7} {}", s.root_short)
            };
            (s.index, label, s.selected, s.is_local)
        })
        .collect();
    // The channel list splits into community channels and direct messages
    // (dms render below them), each labelled for rendering.
    let mut community: Vec<(ChannelId, String)> = Vec::new();
    let mut dms: Vec<(ChannelId, String)> = Vec::new();
    if let Some(sid) = selected_server {
        if let Some(chs) = st.channels_by_server.get(&sid) {
            for ch in chs {
                let label = channel_label(ch, &handles);
                if ch.kind == ChannelKind::Dm {
                    dms.push((ch.id, label));
                } else {
                    community.push((ch.id, label));
                }
            }
        }
    }
    let messages: Vec<Message> = match (selected_server, st.selected_channel) {
        (Some(sid), Some(ch)) => st
            .messages_by_channel
            .get(&(sid, ch))
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    // Owned per-message render data: the author-name onclick closure captures
    // a Copy user id rather than a reference into this render's snapshot
    // (event handlers must be 'static).
    let rows: Vec<(UserId, u32, String, String, String)> = messages
        .iter()
        .map(|m| {
            (
                m.author,
                avatar_hue(m.author),
                display_name(m.author, &handles),
                message_time(m.created_at),
                m.content.clone(),
            )
        })
        .collect();
    // The profile-panel target, precomputed for rendering: rsx has no
    // `if let`, so the modal gates on `is_some` and reads the owned values.
    let profile_target = profile_user();
    let profile_name: String = profile_target
        .map(|id| display_name(id, &handles))
        .unwrap_or_default();
    let self_id = selected_server.and_then(|sid| st.user_id_by_server.get(&sid).copied());
    let profile_is_self = profile_target.is_some_and(|id| Some(id) == self_id);
    // The id line is only worth showing when a handle differs from it.
    let profile_has_handle = profile_target.is_some_and(|id| handles.contains_key(&id));
    // The selected channel's voice state and membership, for the voice panel.
    let selected_channel_id = st.selected_channel;
    let selected_is_voice = selected_server
        .and_then(|sid| st.channels_by_server.get(&sid))
        .and_then(|chs| chs.iter().find(|c| Some(c.id) == selected_channel_id))
        .is_some_and(|c| c.kind == ChannelKind::Voice);
    let voice: VoiceState = selected_server
        .and_then(|sid| st.voice_by_server.get(&sid))
        .cloned()
        .unwrap_or_default();
    let in_voice = voice.channel.is_some() && voice.channel == selected_channel_id;
    let member_rows: Vec<(u32, String)> = voice
        .members
        .iter()
        .map(|uid| (avatar_hue(*uid), display_name(*uid, &handles)))
        .collect();
    let camera_label = if voice.video_on {
        "Camera: on"
    } else {
        "Camera: off"
    };
    // With no servers joined yet, there is nothing to be "connecting" to —
    // the status line invites adding one instead.
    let who = if st.servers.is_empty() {
        String::new()
    } else {
        selected_server
            .and_then(|sid| st.user_id_by_server.get(&sid).copied())
            .map(|id| match handles.get(&id) {
                Some(h) => format!("you are {h}"),
                None => format!("you are user {id}"),
            })
            .unwrap_or_else(|| "connecting...".to_string())
    };
    // The pairing wizard's visible state, precomputed for rendering (rsx has no
    // `if let`): the owned fields the modal reads, plus whether one is active.
    let pairing = st.pairing.clone();
    let pairing_active = pairing.is_some();
    let pairing_role_label: String = match &pairing {
        Some(v) if v.is_joiner => "This device is the new one".into(),
        Some(_) => "This device is already set up".into(),
        None => String::new(),
    };
    let pairing_out: String = pairing
        .as_ref()
        .map(|v| v.out_blob.clone())
        .unwrap_or_default();
    let pairing_fingerprint: String = pairing
        .as_ref()
        .map(|v| v.fingerprint.clone())
        .unwrap_or_default();
    let pairing_hint: String = pairing.as_ref().map(|v| v.hint.clone()).unwrap_or_default();
    let pairing_err: String = pairing
        .as_ref()
        .map(|v| v.error.clone())
        .unwrap_or_default();
    let pairing_done = pairing.as_ref().is_some_and(|v| v.done);
    let pairing_is_joiner = pairing.as_ref().is_some_and(|v| v.is_joiner);
    let pairing_paired_index = pairing.as_ref().and_then(|v| v.paired_index);
    // The app root carries the theme so CSS can force the palette (System
    // leaves it to the prefers-color-scheme media query).
    let theme_attr = match st.theme {
        Theme::System => "system",
        Theme::Light => "light",
        Theme::Dark => "dark",
    };
    // The theme choices for the settings modal, in order.
    let theme_options = [
        (Theme::System, "System"),
        (Theme::Light, "Light"),
        (Theme::Dark, "Dark"),
    ];
    // Owned copy for the Send handler: event handlers must be 'static, so they
    // capture values, not references into this render's snapshot.
    let send_channel = st.selected_channel;

    // The join prompt's owned render data: event handlers must be 'static, so
    // they capture owned values, not references into this render's snapshot.
    let join_prompt = st.join_prompt.clone();
    let jp_server_id = join_prompt.as_ref().map(|p| p.server_id);
    let jp_name: String = join_prompt
        .as_ref()
        .map(|p| p.server_name.clone())
        .unwrap_or_default();
    let jp_known: Vec<(usize, String)> = join_prompt
        .as_ref()
        .map(|p| p.known.clone())
        .unwrap_or_default();

    // First run: no identity yet — the setup screen stands in for the main UI
    // until the user creates one (the pool task waits for the same command).
    if st.setup_needed {
        return rsx! {
            div { class: "app", "data-theme": theme_attr,
                div { class: "setup",
                    p { class: "setup-title", "Welcome to Harmony" }
                    p {
                        class: "setup-text",
                        "This device needs an identity before it can sign, share, or join a server. Create one to get started."
                    }
                    button {
                        class: "join",
                        onclick: move |_| {
                            let tx = cmd_tx.read();
                            platform::send(&tx, UiCommand::CreateIdentity);
                        },
                        "Create my identity"
                    }
                }
            }
        };
    }

    rsx! {
        div { class: "app", "data-theme": theme_attr,
            // Server list (leftmost column).
            nav { class: "servers",
                for (id, name) in servers {
                    button {
                        class: if selected_server == Some(id) { "server active" } else { "server" },
                        onclick: move |_| {
                            let tx = cmd_tx.read();
                            platform::send(&tx, UiCommand::SelectServer(id));
                        },
                        "{server_initials(&name)}"
                    }
                }
                button {
                    class: "server add",
                    onclick: move |_| {
                        join_open.set(true);
                    },
                    "+"
                }
                button {
                    class: "server account",
                    onclick: move |_| {
                        recovery_open.set(true);
                    },
                    "🔑"
                }
                button {
                    class: "server pair",
                    onclick: move |_| {
                        pairing_open.set(true);
                    },
                    "🔗"
                }
                button {
                    class: "server profile",
                    onclick: move |_| {
                        // Pre-fill with this device's handle on the selected
                        // server, if it has one.
                        let st = state.read();
                        let current = st
                            .selected_server
                            .and_then(|sid| {
                                let uid = *st.user_id_by_server.get(&sid)?;
                                st.handles_by_server.get(&sid)?.get(&uid).cloned()
                            })
                            .unwrap_or_default();
                        profile_handle.set(current);
                        profile_open.set(true);
                    },
                    "⚙"
                }
            }
            // Channel list for the selected server.
            nav { class: "channels",
                if selected_server.is_some() {
                    p { class: "channels-heading", "{selected_server_name}" }
                    button {
                        class: "refresh",
                        onclick: move |_| {
                            let tx = cmd_tx.read();
                            platform::send(&tx, UiCommand::RefreshChannels);
                        },
                        "Refresh"
                    }
                    for (ch_id, label) in community {
                        button {
                            class: if st.selected_channel == Some(ch_id) { "channel active" } else { "channel" },
                            onclick: move |_| {
                                let tx = cmd_tx.read();
                                platform::send(&tx, UiCommand::SelectChannel(ch_id));
                            },
                            "{label}"
                        }
                    }
                    if !dms.is_empty() {
                        p { class: "dm-heading", "Direct messages" }
                        for (ch_id, label) in dms {
                            button {
                                class: if st.selected_channel == Some(ch_id) { "channel active" } else { "channel" },
                                onclick: move |_| {
                                    let tx = cmd_tx.read();
                                    platform::send(&tx, UiCommand::SelectChannel(ch_id));
                                },
                                "{label}"
                            }
                        }
                    }
                }
            }
            // Message pane for the selected (server, channel).
            main { class: "main",
                p { class: "status", "{st.status}" }
                p { class: "who", "{who}" }
                if selected_is_voice {
                    div { class: "voice-panel",
                        p { class: "voice-title", "Voice" }
                        if voice.joining {
                            p { class: "voice-status", "connecting..." }
                        }
                        if !voice.error.is_empty() {
                            p { class: "recovery-error", "{voice.error}" }
                        }
                        if in_voice {
                            div { class: "voice-members",
                                for (hue, name) in member_rows {
                                    div { class: "voice-member",
                                        div {
                                            class: "avatar",
                                            style: format!("background: hsl({hue}, 55%, 45%)"),
                                        }
                                        span { class: "voice-member-name", "{name}" }
                                    }
                                }
                            }
                            div { class: "voice-controls",
                                button {
                                    class: "voice-camera",
                                    onclick: move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::ToggleVideo);
                                    },
                                    "{camera_label}"
                                }
                                button {
                                    class: "voice-leave",
                                    onclick: move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::LeaveVoice);
                                    },
                                    "Leave"
                                }
                            }
                        } else if !voice.joining {
                            button {
                                class: "voice-join",
                                onclick: move |_| {
                                    let tx = cmd_tx.read();
                                    platform::send(
                                        &tx,
                                        UiCommand::JoinVoice(selected_channel_id.unwrap_or(0)),
                                    );
                                },
                                "Join"
                            }
                        }
                    }
                } else {
                    div { class: "messages",
                        for (author, hue, name, time, content) in rows {
                            div { class: "message",
                                div {
                                    class: "avatar",
                                    style: format!("background: hsl({hue}, 55%, 45%)"),
                                }
                                div { class: "message-body",
                                    div { class: "message-header",
                                        span {
                                            class: "message-author",
                                            onclick: move |_| profile_user.set(Some(author)),
                                            "{name}"
                                        }
                                        span { class: "message-time", "{time}" }
                                    }
                                    div { class: "message-content", "{content}" }
                                }
                            }
                        }
                    }
                }
                input {
                    class: "draft",
                    value: "{draft}",
                    oninput: move |e| draft.set(e.value()),
                    placeholder: "Message",
                }
                button {
                    class: "send",
                    onclick: move |_| {
                        if let Some(ch) = send_channel {
                            let tx = cmd_tx.read();
                            platform::send(&tx, UiCommand::Send(ch, draft()));
                            draft.set(String::new());
                        }
                    },
                    "Send"
                }
            }
            if join_open() {
                div { class: "modal-overlay",
                    div { class: "modal",
                        p { class: "modal-title", "Join a server" }
                        input {
                            class: "join-input",
                            value: "{join_name}",
                            oninput: move |e| join_name.set(e.value()),
                            placeholder: "Server name",
                        }
                        input {
                            class: "join-input",
                            value: "{join_address}",
                            oninput: move |e| join_address.set(e.value()),
                            placeholder: "ws://host:port",
                        }
                        div { class: "modal-actions",
                            button {
                                class: "join",
                                onclick: move |_| {
                                    let tx = cmd_tx.read();
                                    platform::send(
                                        &tx,
                                        UiCommand::JoinServer(join_name(), join_address()),
                                    );
                                    join_open.set(false);
                                    join_name.set(String::new());
                                    join_address.set(String::new());
                                },
                                "Join"
                            }
                            button {
                                class: "cancel",
                                onclick: move |_| {
                                    join_open.set(false);
                                },
                                "Cancel"
                            }
                        }
                    }
                }
            }
            if jp_server_id.is_some() {
                div { class: "modal-overlay",
                    div { class: "modal",
                        p { class: "modal-title", "Join {jp_name}?" }
                        p {
                            class: "recovery-label",
                            "This server does not recognise this device's identity. Join as a new user, or switch to an identity it knows."
                        }
                        div { class: "modal-actions",
                            button {
                                class: "join",
                                onclick: {
                                    let sid = jp_server_id.unwrap_or(0);
                                    move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::ConfirmJoin(sid));
                                    }
                                },
                                "Join as a new user"
                            }
                        }
                        for (index, label) in &jp_known {
                            button {
                                class: "join",
                                onclick: {
                                    let i = *index;
                                    move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::SelectIdentity(i));
                                    }
                                },
                                "Switch to {label}"
                            }
                        }
                        div { class: "modal-actions",
                            button {
                                class: "cancel",
                                onclick: {
                                    let sid = jp_server_id.unwrap_or(0);
                                    move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::CancelJoin(sid));
                                    }
                                },
                                "Cancel"
                            }
                        }
                    }
                }
            }
            if recovery_open() {
                div { class: "modal-overlay",
                    div { class: "modal wide",
                        p { class: "modal-title", "Identity recovery" }
                        p { class: "recovery-label", "Export your identities as a recovery blob:" }
                        input {
                            class: "join-input",
                            "type": "password",
                            value: "{recovery_pass_out}",
                            oninput: move |e| recovery_pass_out.set(e.value()),
                            placeholder: "Passphrase (optional)",
                        }
                        div { class: "modal-actions",
                            button {
                                class: "join",
                                onclick: move |_| {
                                    match export_recovery_blob(&recovery_pass_out()) {
                                        Ok(blob) => {
                                            recovery_out.set(blob);
                                            recovery_err.set(String::new());
                                        }
                                        Err(e) => {
                                            recovery_out.set(String::new());
                                            recovery_err.set(format!("export failed: {e}"));
                                        }
                                    }
                                },
                                "Export"
                            }
                        }
                        if !recovery_out().is_empty() {
                            textarea {
                                class: "recovery-blob",
                                readonly: true,
                                rows: 4,
                                value: "{recovery_out}",
                            }
                        }
                        p { class: "recovery-label", "Import identities from a recovery blob:" }
                        textarea {
                            class: "recovery-blob",
                            rows: 4,
                            value: "{recovery_in}",
                            oninput: move |e| recovery_in.set(e.value()),
                            placeholder: "Paste recovery blob",
                        }
                        input {
                            class: "join-input",
                            "type": "password",
                            value: "{recovery_pass_in}",
                            oninput: move |e| recovery_pass_in.set(e.value()),
                            placeholder: "Passphrase (if the blob is encrypted)",
                        }
                        if !recovery_err().is_empty() {
                            p { class: "recovery-error", "{recovery_err}" }
                        }
                        div { class: "modal-actions",
                            button {
                                class: "join",
                                onclick: move |_| {
                                    match import_recovery_blob(&recovery_in(), &recovery_pass_in()) {
                                        Ok(()) => {
                                            // The vault is saved; have the pool task
                                            // re-identify live (rebuild the connections)
                                            // instead of waiting for a reload.
                                            let tx = cmd_tx.read();
                                            platform::send(&tx, UiCommand::ReidentifyDevice);
                                            recovery_open.set(false);
                                            recovery_in.set(String::new());
                                            recovery_pass_in.set(String::new());
                                            recovery_err.set(String::new());
                                        }
                                        Err(e) => recovery_err.set(format!("import failed: {e}")),
                                    }
                                },
                                "Import"
                            }
                            button {
                                class: "cancel",
                                onclick: move |_| {
                                    recovery_open.set(false);
                                },
                                "Cancel"
                            }
                        }
                    }
                }
            }
            if pairing_open() {
                div { class: "modal-overlay",
                    div { class: "modal wide pairing",
                        p { class: "modal-title", "Pair a device" }
                        if !pairing_active {
                            p { class: "recovery-label",
                                "Pair this device with another so they share one identity. Choose the role this device plays:"
                            }
                            div { class: "modal-actions",
                                button {
                                    class: "join",
                                    onclick: move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::PairingStart(true));
                                    },
                                    "Join an existing account"
                                }
                                button {
                                    class: "join",
                                    onclick: move |_| {
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::PairingStart(false));
                                    },
                                    "Add a new device"
                                }
                                button {
                                    class: "cancel",
                                    onclick: move |_| {
                                        pairing_open.set(false);
                                    },
                                    "Cancel"
                                }
                            }
                        }
                        if pairing_active {
                            p { class: "recovery-label", "{pairing_role_label}" }
                            if !pairing_hint.is_empty() {
                                p { class: "recovery-label", "{pairing_hint}" }
                            }
                            if !pairing_out.is_empty() {
                                p { class: "recovery-label", "Copy this to the other device:" }
                                textarea {
                                    class: "recovery-blob",
                                    readonly: true,
                                    rows: 4,
                                    value: "{pairing_out}",
                                }
                            }
                            if !pairing_fingerprint.is_empty() {
                                p { class: "pairing-fingerprint", "Fingerprint: {pairing_fingerprint}" }
                                div { class: "modal-actions",
                                    button {
                                        class: "join",
                                        onclick: move |_| {
                                            let tx = cmd_tx.read();
                                            platform::send(&tx, UiCommand::PairingProceed);
                                        },
                                        "Fingerprint matches — continue"
                                    }
                                }
                            }
                            if !pairing_done && pairing_fingerprint.is_empty() {
                                textarea {
                                    class: "recovery-blob",
                                    rows: 4,
                                    value: "{pairing_blob_in}",
                                    oninput: move |e| pairing_blob_in.set(e.value()),
                                    placeholder: "Paste the other device's blob",
                                }
                                div { class: "modal-actions",
                                    button {
                                        class: "join",
                                        onclick: move |_| {
                                            let blob = pairing_blob_in();
                                            let tx = cmd_tx.read();
                                            platform::send(&tx, UiCommand::PairingSubmit(blob));
                                            pairing_blob_in.set(String::new());
                                        },
                                        "Submit"
                                    }
                                }
                            }
                            if !pairing_err.is_empty() {
                                p { class: "recovery-error", "{pairing_err}" }
                            }
                            div { class: "modal-actions",
                                if pairing_done {
                                    if pairing_is_joiner && pairing_paired_index.is_some() {
                                        // Q3: the joiner chooses whether to
                                        // present the identity it just paired
                                        // (it is in the vault either way).
                                        button {
                                            class: "join",
                                            onclick: {
                                                let i = pairing_paired_index.unwrap_or(0);
                                                move |_| {
                                                    let tx = cmd_tx.read();
                                                    platform::send(&tx, UiCommand::PairingPresent(i));
                                                }
                                            },
                                            "Present now"
                                        }
                                        button {
                                            class: "cancel",
                                            onclick: move |_| {
                                                let tx = cmd_tx.read();
                                                platform::send(&tx, UiCommand::PairingCancel);
                                                pairing_open.set(false);
                                                pairing_blob_in.set(String::new());
                                            },
                                            "Stay with current"
                                        }
                                    } else {
                                        button {
                                            class: "join",
                                            onclick: move |_| {
                                                pairing_open.set(false);
                                                pairing_blob_in.set(String::new());
                                            },
                                            "Done"
                                        }
                                    }
                                }
                                if !pairing_done {
                                    button {
                                        class: "cancel",
                                        onclick: move |_| {
                                            let tx = cmd_tx.read();
                                            platform::send(&tx, UiCommand::PairingCancel);
                                            pairing_open.set(false);
                                            pairing_blob_in.set(String::new());
                                        },
                                        "Cancel"
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if profile_open() {
                div { class: "modal-overlay",
                    div { class: "modal",
                        p { class: "modal-title", "Settings" }
                        p { class: "recovery-label", "Identities" }
                        p { class: "recovery-label",
                            "One identity is presented at a time; switching reconnects every server as it."
                        }
                        for (index, label, selected, is_local) in &identities {
                            div { class: "device-row",
                                span { class: "device-key", "{label}" }
                                if *selected {
                                    span { class: "recovery-label", "presenting" }
                                }
                                if !*selected {
                                    button {
                                        class: "join",
                                        onclick: {
                                            let i = *index;
                                            move |_| {
                                                let tx = cmd_tx.read();
                                                platform::send(&tx, UiCommand::SelectIdentity(i));
                                            }
                                        },
                                        "Present"
                                    }
                                }
                                if !*is_local {
                                    button {
                                        class: "cancel",
                                        onclick: {
                                            let i = *index;
                                            move |_| {
                                                let tx = cmd_tx.read();
                                                platform::send(&tx, UiCommand::RemoveIdentity(i));
                                            }
                                        },
                                        "Remove"
                                    }
                                }
                            }
                        }
                        p { class: "recovery-label",
                            "Removing stops hosting the identity here; it stays authorized on the server."
                        }
                        p { class: "recovery-label", "Appearance" }
                        div { class: "theme-options",
                            for (value, label) in theme_options {
                                button {
                                    class: if st.theme == value {
                                        "theme-option active"
                                    } else {
                                        "theme-option"
                                    },
                                    onclick: move |_| {
                                        // Apply immediately and persist; the
                                        // app root's data-theme follows.
                                        state.write().theme = value;
                                        let _ = save_settings(&Settings { theme: value });
                                    },
                                    "{label}"
                                }
                            }
                        }
                        p { class: "recovery-label", "Profile" }
                        p {
                            class: "recovery-label",
                            "Display handle on {selected_server_name}:"
                        }
                        input {
                            class: "join-input",
                            value: "{profile_handle}",
                            oninput: move |e| profile_handle.set(e.value()),
                            placeholder: "e.g. alice",
                        }
                        p { class: "recovery-label", "Devices" }
                        if unpairable.is_empty() {
                            p { class: "recovery-label", "No other devices paired." }
                        }
                        for (key, short) in &unpairable {
                            div { class: "device-row",
                                span { class: "device-key", "{short}" }
                                button {
                                    class: "cancel",
                                    onclick: {
                                        let k = key.clone();
                                        move |_| {
                                            let tx = cmd_tx.read();
                                            platform::send(&tx, UiCommand::UnpairDevice(k.clone()));
                                        }
                                    },
                                    "Unpair"
                                }
                            }
                        }
                        div { class: "modal-actions",
                            button {
                                class: "join",
                                onclick: move |_| {
                                    let tx = cmd_tx.read();
                                    platform::send(&tx, UiCommand::SetHandle(profile_handle()));
                                    profile_open.set(false);
                                },
                                "Save"
                            }
                            button {
                                class: "cancel",
                                onclick: move |_| {
                                    profile_open.set(false);
                                },
                                "Cancel"
                            }
                        }
                    }
                }
            }
            if profile_target.is_some() {
                div { class: "modal-overlay",
                    div { class: "modal",
                        p { class: "modal-title", "{profile_name}" }
                        if profile_has_handle {
                            p { class: "recovery-label", "user {profile_target.unwrap_or(0)}" }
                        }
                        if !profile_is_self {
                            div { class: "modal-actions",
                                button {
                                    class: "join",
                                    onclick: move |_| {
                                        let target = profile_target.unwrap_or(0);
                                        let tx = cmd_tx.read();
                                        platform::send(&tx, UiCommand::OpenDm(target));
                                        profile_user.set(None);
                                    },
                                    "Start DM"
                                }
                                button {
                                    class: "cancel",
                                    onclick: move |_| {
                                        profile_user.set(None);
                                    },
                                    "Close"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn main() {
    dioxus::launch(app);
}
