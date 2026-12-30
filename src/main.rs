mod config;
mod hal;
mod moonlight;
mod web;

#[cfg(test)]
mod tests;

use anyhow::Result;
use clap::Parser;
use config::{StateStore, DEFAULT_CONFIG_DIR};
use hal::{Hal, MockGpioController, MockHidSink, MockVideoSource};
#[cfg(feature = "sg2002")]
use hal::{GpioController, HidSink, VideoSource};
use moonlight::{
    audio_rtp::spawn_audio_rtp_thread,
    enet_control::spawn_enet_control_thread,
    nvhttp::{run_http_server, run_https_server, NvHttpContext},
    pairing::PairingManager,
    rtsp::{run_rtsp_server, RtspContext},
    session::SessionCoordinator,
    video_rtp::spawn_video_rtp_thread,
};
use std::path::PathBuf;
use std::sync::Arc;
use web::{run_web_server, WebContext};

#[derive(Parser, Debug)]
#[command(name = "nanokvm-moonlight", about = "Ultra-light Moonlight IP-KVM host for Sipeed NanoKVM")]
struct Args {
    /// Directory for config.json, clients.json, server.pem, server.key
    #[arg(long, default_value = DEFAULT_CONFIG_DIR)]
    config_dir: PathBuf,

    /// Run with mock HDMI/HID/GPIO HAL (for host testing and QEMU smoke tests)
    #[arg(long)]
    mock: bool,

    /// Override Web UI HTTP port (defaults to config.web_port = 80)
    #[arg(long)]
    web_port: Option<u16>,
}

fn build_hal(args: &Args, libkvm_path: &str) -> Arc<Hal> {
    if args.mock {
        tracing::info!("Starting with MOCK HAL (video H.265/H.264, HID, GPIO)");
        return Arc::new(Hal {
            video: Arc::new(MockVideoSource::new(true)),
            hid: Arc::new(MockHidSink::default()),
            gpio: Arc::new(MockGpioController),
        });
    }

    #[cfg(feature = "sg2002")]
    {
        let video: Arc<dyn VideoSource> = match hal::sg2002_video::Sg2002VideoSource::open(libkvm_path) {
            Ok(v) => Arc::new(v),
            Err(e) => {
                tracing::error!("SG2002 video init failed ({e}); falling back to mock video source");
                Arc::new(MockVideoSource::new(false))
            }
        };
        let hid: Arc<dyn HidSink> = Arc::new(hal::hid::UsbGadgetHid::new());
        let gpio: Arc<dyn GpioController> = Arc::new(hal::gpio::SysfsGpio::detect());
        return Arc::new(Hal { video, hid, gpio });
    }

    #[cfg(not(feature = "sg2002"))]
    {
        let _ = libkvm_path;
        tracing::warn!("Built without sg2002 feature; using mock HAL");
        Arc::new(Hal {
            video: Arc::new(MockVideoSource::new(true)),
            hid: Arc::new(MockHidSink::default()),
            gpio: Arc::new(MockGpioController),
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nanokvm_moonlight=info".into()),
        )
        .with_target(false)
        .init();

    let args = Args::parse();
    let store = StateStore::load_or_init(&args.config_dir, args.web_port)?;
    let cfg = store.config.read().clone();
    let hal = build_hal(&args, &cfg.libkvm_path);
    let pairing = Arc::new(PairingManager::new(store.clone()));
    let sessions = SessionCoordinator::new();

    tracing::info!(
        "NanoKVM Moonlight starting: hostname='{}', H.265={}, web=:{}, http=:{}, https=:{}, rtsp=:{}, video=udp:{}, control=udp:{}",
        cfg.hostname,
        hal.video.supports_h265(),
        cfg.web_port,
        cfg.http_port,
        cfg.https_port,
        cfg.rtsp_port,
        cfg.video_port,
        cfg.control_port,
    );

    // Real-time streaming/input threads
    let _enet = spawn_enet_control_thread(cfg.control_port, sessions.clone(), hal.hid.clone());
    let _video = spawn_video_rtp_thread(cfg.video_port, hal.clone(), sessions.clone());
    let _audio = spawn_audio_rtp_thread(cfg.audio_port, sessions.clone());

    // Async control-plane servers
    let nvhttp_ctx = Arc::new(NvHttpContext {
        store: store.clone(),
        hal: hal.clone(),
        pairing: pairing.clone(),
        sessions: sessions.clone(),
    });
    let rtsp_ctx = Arc::new(RtspContext {
        store: store.clone(),
        hal: hal.clone(),
        sessions: sessions.clone(),
    });
    let web_ctx = Arc::new(WebContext {
        store: store.clone(),
        hal: hal.clone(),
        pairing: pairing.clone(),
        sessions: sessions.clone(),
    });

    let h_http = tokio::spawn(run_http_server(nvhttp_ctx.clone(), cfg.http_port));
    let h_https = tokio::spawn(run_https_server(nvhttp_ctx, cfg.https_port));
    let h_rtsp = tokio::spawn(run_rtsp_server(rtsp_ctx, cfg.rtsp_port));
    let h_web = tokio::spawn(run_web_server(web_ctx, cfg.web_port));

    // Wait for SIGINT/SIGTERM for clean hardware shutdown
    let _ = wait_shutdown().await;
    tracing::info!("Shutting down cleanly...");
    sessions.stop_active();
    let _ = hal.hid.release_all();
    hal.video.shutdown();
    h_http.abort();
    h_https.abort();
    h_rtsp.abort();
    h_web.abort();
    Ok(())
}

async fn wait_shutdown() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
