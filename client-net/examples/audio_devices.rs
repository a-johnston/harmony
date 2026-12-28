//! List the audio devices cpal sees and mark the system defaults — the
//! diagnostic for "which microphone and speaker is the voice backend
//! actually using?".
//!
//! Run: `cargo run -p harmony-client-net --example audio_devices`

use cpal::traits::{DeviceTrait, HostTrait};

fn main() {
    let host = cpal::default_host();
    let default_in = host.default_input_device();
    let default_out = host.default_output_device();

    println!("=== input devices ===");
    for device in host.input_devices().expect("enumerate input devices") {
        let is_default = default_in
            .as_ref()
            .is_some_and(|d| d.id().ok() == device.id().ok());
        println!(
            "{}{}",
            device,
            if is_default { "   [DEFAULT INPUT]" } else { "" }
        );
        if is_default {
            match device.default_input_config() {
                Ok(config) => println!(
                    "    default config: {} Hz, {} channels, {:?}",
                    config.sample_rate(),
                    config.channels(),
                    config.sample_format()
                ),
                Err(e) => println!("    default config: error: {e}"),
            }
        }
    }

    println!("\n=== output devices ===");
    for device in host.output_devices().expect("enumerate output devices") {
        let is_default = default_out
            .as_ref()
            .is_some_and(|d| d.id().ok() == device.id().ok());
        println!(
            "{}{}",
            device,
            if is_default {
                "   [DEFAULT OUTPUT]"
            } else {
                ""
            }
        );
        if is_default {
            match device.default_output_config() {
                Ok(config) => println!(
                    "    default config: {} Hz, {} channels, {:?}",
                    config.sample_rate(),
                    config.channels(),
                    config.sample_format()
                ),
                Err(e) => println!("    default config: error: {e}"),
            }
        }
    }
}
