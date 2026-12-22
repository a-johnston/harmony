//! Harmony front end: a thin dioxus shell over `harmony-client-net` /
//! `harmony-client-lib`. All protocol and connection logic lives in those
//! crates; this file only renders events and routes UI commands to the
//! background connection task.
//!
//! One codebase, two targets (PLAN.md -> "dioxus (desktop + web/WASM), sharing
//! one codebase"): the `desktop` feature builds a native app on
//! [`DesktopConnection`](harmony_client_net::DesktopConnection) (tokio), the
//! `web` feature builds a browser app on
//! [`WebConnection`](harmony_client_net::WebConnection) (wasm). The two
//! transports expose the same API, so the UI below is shared; only the command
//! channel and the event/command loop are cfg'd, because the targets run on
//! different executors (tokio's multi-thread runtime vs the wasm
//! single-thread executor, which has no `tokio::select!`).

use dioxus::prelude::*;
use harmony_client_lib::{setup_device, ConnectionEvent};
use harmony_protocol::{ChannelId, ChannelInfo, Message};

/// The device secret for this dev client. Devices are ephemeral (a fresh one
/// is generated each launch; persistence is a follow-up), so this only seeds
/// the transfer-key derivation for the current session.
const DEVICE_SECRET: &[u8] = b"harmony dev client secret";

/// The server this dev client connects to. A settings screen / persistence is a
/// follow-up; for now the client targets a locally running server. Desktop
/// takes a bare `host:port` (the transport builds the `ws://` URL); the web
/// transport takes the full WebSocket URL.
#[cfg(feature = "desktop")]
const SERVER: &str = "127.0.0.1:9000";
#[cfg(feature = "web")]
const SERVER: &str = "ws://127.0.0.1:9000";

/// A command from the UI to the background connection task. The task owns the
/// connection, so every action that touches it is routed here.
enum UiCommand {
    SelectChannel(ChannelId),
    Send(ChannelId, String),
}

fn channel_label(ch: &ChannelInfo) -> String {
    ch.name.clone().unwrap_or_else(|| "(unnamed)".to_string())
}

/// The command channel + send helper, per target. The UI holds the sender (in a
/// signal) and the connection task owns the receiver; both targets use the same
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
    /// connection task is wedged, in which case dropping the command is the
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

/// Connect, then drive the connection from a background task: surface server
/// pushes (new messages) into the `messages` signal and execute UI commands
/// (select a channel -> load its history; send -> put a message on the wire).
///
/// Desktop flavour: tokio runtime, `tokio::select!`, tokio channel.
#[cfg(feature = "desktop")]
fn start_connection(
    cmd_rx: platform::CmdReceiver,
    channels: Signal<Vec<ChannelInfo>>,
    messages: Signal<Vec<Message>>,
    selected: Signal<Option<ChannelId>>,
    status: Signal<String>,
) {
    let mut cmd_rx = cmd_rx;
    let mut channels = channels;
    let mut messages = messages;
    let mut selected = selected;
    let mut status = status;

    // dioxus's `spawn` (not `tokio::spawn`): the captured `Signal`s are !Send
    // (RefCell-based), and `spawn` runs the future on the current scope's
    // executor without a `Send` bound. It maps to a local spawn on web too.
    spawn(async move {
        let device = setup_device(DEVICE_SECRET);
        let addr: std::net::SocketAddr = SERVER.parse().expect("valid server addr");
        let mut conn = match harmony_client_net::DesktopConnection::connect(addr, device).await {
            Ok(c) => c,
            Err(e) => {
                status.set(format!("connect failed: {e}"));
                return;
            }
        };
        status.set("connected".into());
        if let Ok(chs) = conn.list_channels().await {
            channels.set(chs);
        }

        loop {
            tokio::select! {
                // Server pushes: surface new messages live.
                event = conn.next_event() => {
                    if let Ok(ConnectionEvent::MessageReceived(msg)) = event {
                        messages.write().push(msg);
                    }
                }
                // UI commands: select a channel (load its history) or send.
                cmd = cmd_rx.recv() => {
                    match cmd {
                        Some(UiCommand::SelectChannel(ch)) => {
                            selected.set(Some(ch));
                            if let Ok(hist) = conn.fetch_history(ch, 0, 50).await {
                                messages.set(hist);
                            }
                        }
                        Some(UiCommand::Send(ch, content)) => {
                            let _ = conn.send_message(ch, &content).await;
                        }
                        None => break,
                    }
                }
            }
        }
    });
}

/// Web flavour: wasm single-thread executor (`spawn_local`), `futures_util::select!`
/// (tokio's `select!` needs a tokio runtime, which wasm32 doesn't have), and the
/// futures-channel command stream. The loop body mirrors the desktop one.
#[cfg(feature = "web")]
fn start_connection(
    cmd_rx: platform::CmdReceiver,
    channels: Signal<Vec<ChannelInfo>>,
    messages: Signal<Vec<Message>>,
    selected: Signal<Option<ChannelId>>,
    status: Signal<String>,
) {
    use futures_util::{select, FutureExt, StreamExt};

    let mut cmd_rx = cmd_rx;
    let mut channels = channels;
    let mut messages = messages;
    let mut selected = selected;
    let mut status = status;

    // dioxus's `spawn`: no `Send` bound (the captured `Signal`s are !Send), and
    // on wasm it runs on the single-thread executor — the cross-target
    // equivalent of `tokio::spawn` on desktop.
    spawn(async move {
        let device = setup_device(DEVICE_SECRET);
        let mut conn = match harmony_client_net::WebConnection::connect(SERVER, device).await {
            Ok(c) => c,
            Err(e) => {
                status.set(format!("connect failed: {e}"));
                return;
            }
        };
        status.set("connected".into());
        if let Ok(chs) = conn.list_channels().await {
            channels.set(chs);
        }

        loop {
            // `futures_util::select!` (unlike tokio's) requires each branch
            // future to be `FusedFuture`, hence the `.fuse()` calls.
            select! {
                // Server pushes: surface new messages live.
                event = conn.next_event().fuse() => {
                    if let Ok(ConnectionEvent::MessageReceived(msg)) = event {
                        messages.write().push(msg);
                    }
                }
                // UI commands: select a channel (load its history) or send.
                // A closed channel yields `None` and ends the loop.
                cmd = cmd_rx.next().fuse() => {
                    match cmd {
                        Some(UiCommand::SelectChannel(ch)) => {
                            selected.set(Some(ch));
                            if let Ok(hist) = conn.fetch_history(ch, 0, 50).await {
                                messages.set(hist);
                            }
                        }
                        Some(UiCommand::Send(ch, content)) => {
                            let _ = conn.send_message(ch, &content).await;
                        }
                        None => break,
                    }
                }
            }
        }
    });
}

fn app() -> Element {
    let channels = use_signal(Vec::<ChannelInfo>::new);
    let messages = use_signal(Vec::<Message>::new);
    let selected = use_signal(|| None::<ChannelId>);
    let status = use_signal(|| "connecting...".to_string());
    let mut draft = use_signal(String::new);

    // Command channel: the UI sends commands, the connection task owns the
    // connection and executes them. `Signal` is `Copy`, so the sender can be
    // read from any event handler.
    let (cmd_tx, cmd_rx) = platform::channel();
    let cmd_tx = use_signal(|| cmd_tx);

    use_hook(move || {
        start_connection(cmd_rx, channels, messages, selected, status);
    });

    rsx! {
        div {
            h1 { "Harmony" }
            p { "{status}" }
            ul {
                for ch in channels() {
                    li {
                        button {
                            onclick: move |_| {
                                let tx = cmd_tx.read();
                                platform::send(&tx, UiCommand::SelectChannel(ch.id));
                            },
                            "{channel_label(&ch)}"
                        }
                    }
                }
            }
            ul {
                for msg in messages() {
                    li { "{msg.content}" }
                }
            }
            input {
                value: "{draft}",
                oninput: move |e| draft.set(e.value()),
            }
            button {
                onclick: move |_| {
                    if let Some(ch) = selected() {
                        let tx = cmd_tx.read();
                        platform::send(&tx, UiCommand::Send(ch, draft()));
                    }
                },
                "Send"
            }
        }
    }
}

fn main() {
    dioxus::launch(app);
}
