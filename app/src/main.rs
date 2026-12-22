use std::net::SocketAddr;

use dioxus::prelude::*;
use harmony_client_lib::{setup_device, ConnectionEvent};
use harmony_client_net::DesktopConnection;
use harmony_protocol::{ChannelId, ChannelInfo, Message};

/// The server this dev client connects to. A settings screen / persistence is a
/// follow-up; for now the client targets a locally running server.
const SERVER: &str = "127.0.0.1:9000";

/// A command from the UI to the background connection task. The task owns the
/// [`DesktopConnection`], so every action that touches it is routed here.
enum UiCommand {
    SelectChannel(ChannelId),
    Send(ChannelId, String),
}

fn channel_label(ch: &ChannelInfo) -> String {
    ch.name.clone().unwrap_or_else(|| "(unnamed)".to_string())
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
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<UiCommand>(64);
    let cmd_tx = use_signal(|| cmd_tx);

    use_hook(move || {
        let mut channels = channels;
        let mut messages = messages;
        let mut selected = selected;
        let mut status = status;
        spawn(async move {
            let device = setup_device(b"desktop client dev secret");
            let addr: SocketAddr = SERVER.parse().expect("valid server addr");
            let mut conn = match DesktopConnection::connect(addr, device).await {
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

            let mut cmd_rx = cmd_rx;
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
                                let _ = cmd_tx.read().try_send(UiCommand::SelectChannel(ch.id));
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
                        let _ = cmd_tx.read().try_send(UiCommand::Send(ch, draft()));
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
