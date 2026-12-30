use crate::hal::{Hal, VideoCodec};
use crate::moonlight::session::{LaunchSession, SessionCoordinator};
use std::ffi::c_void;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const FLAG_CONTAINS_PIC_DATA: u8 = 0x01;
const FLAG_EOF: u8 = 0x02;
const FLAG_SOF: u8 = 0x04;
const RTP_HEADER_V2_EXT: u8 = 0x90; // 0x80 | FLAG_EXTENSION (0x10)
const MAX_DATA_SHARDS: usize = 255;

extern "C" {
    fn reed_solomon_init();
    fn reed_solomon_new(data_shards: i32, parity_shards: i32) -> *mut c_void;
    fn reed_solomon_release(rs: *mut c_void);
    fn reed_solomon_encode(
        rs: *mut c_void,
        shards: *mut *mut u8,
        nr_shards: i32,
        bs: i32,
    ) -> i32;
}

/// Build the 8-byte NVIDIA/Sunshine short frame header prepended to the first packet of a frame.
pub fn build_short_frame_header(is_idr: bool, last_payload_len: u16, latency_100us: u16) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0] = 0x01; // short header
    h[1..3].copy_from_slice(&latency_100us.to_le_bytes());
    h[3] = if is_idr { 2 } else { 1 }; // 2 = IDR, 1 = P-frame
    h[4..6].copy_from_slice(&last_payload_len.to_le_bytes());
    h
}

/// Packetize one Annex-B frame into Moonlight RTP video packets (with optional Reed-Solomon FEC).
/// Returns `(packets, parity_packet_count, next_seq)`.
pub fn packetize_video_frame(
    frame_bytes: &[u8],
    is_idr: bool,
    frame_index: u32,
    start_seq: u16,
    rtp_timestamp: u32,
    packet_size: usize,
    fec_percentage: u8,
    min_fec_packets: u8,
) -> (Vec<Vec<u8>>, usize, u16) {
    // 16-byte aligned shard payload size (matches Moonlight Video.h / Sunshine)
    let block_size = ((packet_size.clamp(512, 1392)) / 16) * 16;
    let nv_hdr_len = 16usize; // NV_VIDEO_PACKET
    let payload_per_pkt = block_size - nv_hdr_len;

    let total_raw = 8 + frame_bytes.len();
    let num_data_all = total_raw.div_ceil(payload_per_pkt);
    let last_payload_len = (total_raw - (num_data_all - 1) * payload_per_pkt) as u16;
    let frame_hdr = build_short_frame_header(is_idr, last_payload_len, 0);

    // Flatten short frame header + Annex-B bitstream
    let mut full = Vec::with_capacity(total_raw);
    full.extend_from_slice(&frame_hdr);
    full.extend_from_slice(frame_bytes);

    // Split into FEC blocks of up to MAX_DATA_SHARDS (typically 1 block for KVM frames)
    let max_data_per_block = if fec_percentage > 0 {
        // Keep data + parity <= 255
        ((255 * 100) / (100 + fec_percentage as usize)).min(MAX_DATA_SHARDS)
    } else {
        MAX_DATA_SHARDS
    };

    let mut out_packets = Vec::with_capacity(num_data_all + 8);
    let mut parity_total = 0usize;
    let mut seq = start_seq;

    let chunks: Vec<&[u8]> = full.chunks(max_data_per_block * payload_per_pkt).collect();
    let num_blocks = chunks.len().max(1);

    for (block_idx, block_bytes) in chunks.iter().enumerate() {
        let data_shards = block_bytes.len().div_ceil(payload_per_pkt).max(1);
        let parity_shards = if fec_percentage > 0 {
            let calc = (data_shards * fec_percentage as usize).div_ceil(100);
            let with_min = calc.max(min_fec_packets as usize);
            with_min.min(255usize.saturating_sub(data_shards))
        } else {
            0
        };
        let eff_fec_pct = if data_shards > 0 {
            ((parity_shards * 100) / data_shards).min(255) as u8
        } else {
            0
        };
        let total_shards = data_shards + parity_shards;
        let low_seq = seq;

        // Allocate padded shard buffers (each holds NV_VIDEO_PACKET + payload_per_pkt = block_size)
        let mut shard_bufs: Vec<Vec<u8>> = vec![vec![0u8; block_size]; total_shards];
        for i in 0..data_shards {
            let s_start = i * payload_per_pkt;
            let s_end = (s_start + payload_per_pkt).min(block_bytes.len());
            let mut flags = FLAG_CONTAINS_PIC_DATA;
            if block_idx == 0 && i == 0 {
                flags |= FLAG_SOF;
            }
            if block_idx == num_blocks - 1 && i == data_shards - 1 {
                flags |= FLAG_EOF;
            }

            let stream_pkt_idx = ((low_seq.wrapping_add(i as u16)) as u32) << 8;
            let multi_fec_blocks = ((block_idx as u8) << 4) | (((num_blocks - 1) as u8) << 6);

            let dst = &mut shard_bufs[i];
            dst[0..4].copy_from_slice(&stream_pkt_idx.to_le_bytes());
            dst[4..8].copy_from_slice(&frame_index.to_le_bytes());
            dst[8] = flags;
            dst[9] = 0; // extraFlags
            dst[10] = 0x10; // multiFecFlags
            dst[11] = multi_fec_blocks;
            // fecInfo filled for all shards below
            dst[16..16 + (s_end - s_start)].copy_from_slice(&block_bytes[s_start..s_end]);
        }

        // Generate RS parity shards over the NV_VIDEO_PACKET + payload bytes
        if parity_shards > 0 {
            unsafe {
                reed_solomon_init();
                let rs = reed_solomon_new(data_shards as i32, parity_shards as i32);
                if !rs.is_null() {
                    let mut ptrs: Vec<*mut u8> =
                        shard_bufs.iter_mut().map(|b| b.as_mut_ptr()).collect();
                    reed_solomon_encode(
                        rs,
                        ptrs.as_mut_ptr(),
                        total_shards as i32,
                        block_size as i32,
                    );
                    reed_solomon_release(rs);
                }
            }
            parity_total += parity_shards;
        }

        // Prepend RTP_PACKET (12B) + reserved (4B) and populate fecInfo for each shard
        for i in 0..total_shards {
            let fec_info: u32 = ((i as u32) << 12)
                | ((data_shards as u32) << 22)
                | ((eff_fec_pct as u32) << 4);
            let multi_fec_blocks = ((block_idx as u8) << 4) | (((num_blocks - 1) as u8) << 6);

            let pkt_seq = low_seq.wrapping_add(i as u16);
            let mut pkt = Vec::with_capacity(16 + block_size);
            pkt.push(RTP_HEADER_V2_EXT); // header
            pkt.push(0x00); // packetType = 0 (video)
            pkt.extend_from_slice(&pkt_seq.to_be_bytes());
            pkt.extend_from_slice(&rtp_timestamp.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes()); // ssrc
            pkt.extend_from_slice(&[0u8; 4]); // reserved

            // Copy shard payload, patching frameIndex/multiFecBlocks/fecInfo on every shard
            let shard = &mut shard_bufs[i];
            shard[4..8].copy_from_slice(&frame_index.to_le_bytes());
            shard[11] = multi_fec_blocks;
            shard[12..16].copy_from_slice(&fec_info.to_le_bytes());
            pkt.extend_from_slice(shard);
            out_packets.push(pkt);
        }

        seq = low_seq.wrapping_add(total_shards as u16);
    }

    (out_packets, parity_total, seq)
}

pub fn spawn_video_rtp_thread(
    port: u16,
    hal: Arc<Hal>,
    sessions: Arc<SessionCoordinator>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("ml-video-rtp".to_string())
        .spawn(move || {
            let sock = match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Failed to bind video RTP UDP :{port}: {e}");
                    return;
                }
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(20)));
            tracing::info!("Moonlight Video RTP server listening on UDP 0.0.0.0:{port}");

            let mut client_addr: Option<SocketAddr> = None;
            let mut active_id: u64 = 0;
            let mut last_idr_count: u64 = 0;
            let mut ping_buf = [0u8; 64];
            let mut frame_index: u32 = 1;
            let mut seq: u16 = 0;
            let epoch = Instant::now();
            let mut last_codec = VideoCodec::H264;

            loop {
                // Always check for client UDP PING (NAT punching / address discovery)
                if let Ok((n, src)) = sock.recv_from(&mut ping_buf) {
                    if n >= 4 {
                        if client_addr != Some(src) {
                            tracing::info!("Moonlight video client endpoint: {src}");
                            client_addr = Some(src);
                        }
                    }
                }

                let Some(sess): Option<Arc<LaunchSession>> = sessions.active() else {
                    if active_id != 0 {
                        hal.video.stop_stream(last_codec);
                        active_id = 0;
                        client_addr = None;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                };

                if active_id != sess.id {
                    active_id = sess.id;
                    last_codec = sess.codec;
                    frame_index = 1;
                    seq = 0;
                    last_idr_count = sessions.idr_requests.load(Ordering::Relaxed);
                    hal.video.set_gop(sess.fps.clamp(15, 120) as u8);
                    hal.video.request_idr(sess.codec);
                    tracing::info!(
                        "Video pipeline started: {}x{} @ {}fps, {} kbps, {:?}",
                        sess.width,
                        sess.height,
                        sess.fps,
                        sess.bitrate_kbps,
                        sess.codec
                    );
                }

                let cur_idr = sessions.idr_requests.load(Ordering::Relaxed);
                if cur_idr != last_idr_count {
                    last_idr_count = cur_idr;
                    hal.video.request_idr(sess.codec);
                }

                let Some(dest) = client_addr else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };

                match hal.video.read_frame(
                    sess.codec,
                    sess.width,
                    sess.height,
                    sess.bitrate_kbps.clamp(500, 10000) as u16,
                    sess.fps,
                ) {
                    Ok(Some(frame)) => {
                        let rtp_ts = (epoch.elapsed().as_micros() * 90 / 1000) as u32;
                        let (pkts, parity, next_seq) = packetize_video_frame(
                            &frame.data,
                            frame.is_idr,
                            frame_index,
                            seq,
                            rtp_ts,
                            sess.packet_size as usize,
                            sess.fec_percentage,
                            sess.min_required_fec_packets,
                        );
                        seq = next_seq;
                        frame_index = frame_index.wrapping_add(1);
                        let pkt_count = pkts.len() as u64;
                        for pkt in pkts {
                            let _ = sock.send_to(&pkt, dest);
                        }
                        sessions.frames_sent.fetch_add(1, Ordering::Relaxed);
                        sessions.packets_sent.fetch_add(pkt_count, Ordering::Relaxed);
                        sessions
                            .fec_packets_sent
                            .fetch_add(parity as u64, Ordering::Relaxed);
                    }
                    Ok(None) => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => {
                        tracing::debug!("read_frame error: {e}");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })
        .expect("spawn video rtp thread")
}
