use super::keymap::{ascii_to_hid, moonlight_mods_to_hid, vk_to_hid};
use super::HidSink;
use anyhow::Result;
use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

const HID_KEYBOARD: &str = "/dev/hidg0";
const HID_MOUSE_REL: &str = "/dev/hidg1";
const HID_MOUSE_ABS: &str = "/dev/hidg2";

#[derive(Default)]
struct KeyboardState {
    mods: u8,
    keys: [u8; 6],
}

impl KeyboardState {
    fn press(&mut self, mod_bit: u8, usage: u8) {
        self.mods |= mod_bit;
        if usage != 0 && !self.keys.contains(&usage) {
            if let Some(slot) = self.keys.iter_mut().find(|k| **k == 0) {
                *slot = usage;
            }
        }
    }

    fn release(&mut self, mod_bit: u8, usage: u8) {
        self.mods &= !mod_bit;
        if usage != 0 {
            for slot in self.keys.iter_mut() {
                if *slot == usage {
                    *slot = 0;
                }
            }
        }
    }

    fn clear(&mut self) {
        self.mods = 0;
        self.keys = [0; 6];
    }

    fn report(&self, extra_mods: u8) -> [u8; 8] {
        [
            self.mods | extra_mods,
            0,
            self.keys[0],
            self.keys[1],
            self.keys[2],
            self.keys[3],
            self.keys[4],
            self.keys[5],
        ]
    }
}

struct GadgetFile {
    path: &'static str,
    file: Option<File>,
}

impl GadgetFile {
    fn new(path: &'static str) -> Self {
        Self { path, file: None }
    }

    fn open_if_needed(&mut self) -> Option<&mut File> {
        if self.file.is_none() {
            let f = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(self.path)
                .ok()?;
            self.file = Some(f);
        }
        self.file.as_mut()
    }

    fn write_report(&mut self, data: &[u8]) {
        let deadline = Instant::now() + Duration::from_millis(25);
        loop {
            let Some(f) = self.open_if_needed() else {
                return;
            };
            match f.write(data) {
                Ok(_) => return,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => {
                    tracing::debug!("HID write to {} failed ({e}); reopening", self.path);
                    self.file = None;
                    return;
                }
            }
        }
    }
}

pub struct UsbGadgetHid {
    kb: Mutex<(GadgetFile, KeyboardState)>,
    m_rel: Mutex<(GadgetFile, u8)>,
    m_abs: Mutex<(GadgetFile, u8, u16, u16)>,
}

impl UsbGadgetHid {
    pub fn new() -> Self {
        Self {
            kb: Mutex::new((GadgetFile::new(HID_KEYBOARD), KeyboardState::default())),
            m_rel: Mutex::new((GadgetFile::new(HID_MOUSE_REL), 0)),
            m_abs: Mutex::new((GadgetFile::new(HID_MOUSE_ABS), 0, 16384, 16384)),
        }
    }

    /// Moonlight mouse buttons: 1=left, 2=middle, 3=right -> USB HID bit0=left, bit1=right, bit2=middle.
    fn map_button_bit(button: u8) -> u8 {
        match button {
            1 => 0x01,
            2 => 0x04,
            3 => 0x02,
            _ => 0x00,
        }
    }

    pub fn build_abs_report(buttons: u8, x: i16, y: i16, width: i16, height: i16, wheel: i8) -> [u8; 6] {
        let w = width.max(1) as f32;
        let h = height.max(1) as f32;
        let nx = ((x.max(0) as f32) / w * 32767.0).round().clamp(0.0, 32767.0) as u16;
        let ny = ((y.max(0) as f32) / h * 32767.0).round().clamp(0.0, 32767.0) as u16;
        let [xl, xh] = nx.to_le_bytes();
        let [yl, yh] = ny.to_le_bytes();
        [buttons, xl, xh, yl, yh, wheel as u8]
    }
}

impl Default for UsbGadgetHid {
    fn default() -> Self {
        Self::new()
    }
}

impl HidSink for UsbGadgetHid {
    fn key_event(&self, vk: u16, modifiers: u8, down: bool) -> Result<()> {
        let (mod_bit, usage) = vk_to_hid(vk);
        if mod_bit == 0 && usage == 0 {
            return Ok(());
        }
        let mut guard = self.kb.lock();
        if down {
            guard.1.press(mod_bit, usage);
        } else {
            guard.1.release(mod_bit, usage);
        }
        let extra = moonlight_mods_to_hid(modifiers);
        let report = guard.1.report(if down { extra } else { 0 });
        guard.0.write_report(&report);
        Ok(())
    }

    fn type_text(&self, text: &str) -> Result<()> {
        let mut guard = self.kb.lock();
        for ch in text.chars() {
            if let Some((mods, usage)) = ascii_to_hid(ch) {
                guard.0.write_report(&[mods, 0, usage, 0, 0, 0, 0, 0]);
                std::thread::sleep(Duration::from_millis(6));
                guard.0.write_report(&[0; 8]);
                std::thread::sleep(Duration::from_millis(4));
            }
        }
        Ok(())
    }

    fn mouse_move_rel(&self, dx: i16, dy: i16) -> Result<()> {
        let mut rem_x = dx;
        let mut rem_y = dy;
        let mut guard = self.m_rel.lock();
        let buttons = guard.1;
        while rem_x != 0 || rem_y != 0 {
            let sx = rem_x.clamp(-127, 127);
            let sy = rem_y.clamp(-127, 127);
            guard.0.write_report(&[buttons, sx as i8 as u8, sy as i8 as u8, 0]);
            rem_x -= sx;
            rem_y -= sy;
        }
        Ok(())
    }

    fn mouse_move_abs(&self, x: i16, y: i16, width: i16, height: i16) -> Result<()> {
        let mut guard = self.m_abs.lock();
        let buttons = guard.1;
        let report = Self::build_abs_report(buttons, x, y, width, height, 0);
        guard.2 = u16::from_le_bytes([report[1], report[2]]);
        guard.3 = u16::from_le_bytes([report[3], report[4]]);
        guard.0.write_report(&report);
        Ok(())
    }

    fn mouse_button(&self, button: u8, down: bool) -> Result<()> {
        let bit = Self::map_button_bit(button);
        if bit == 0 {
            return Ok(());
        }
        {
            let mut rel = self.m_rel.lock();
            if down {
                rel.1 |= bit;
            } else {
                rel.1 &= !bit;
            }
            let b = rel.1;
            rel.0.write_report(&[b, 0, 0, 0]);
        }
        {
            let mut abs = self.m_abs.lock();
            if down {
                abs.1 |= bit;
            } else {
                abs.1 &= !bit;
            }
            let b = abs.1;
            let [xl, xh] = abs.2.to_le_bytes();
            let [yl, yh] = abs.3.to_le_bytes();
            abs.0.write_report(&[b, xl, xh, yl, yh, 0]);
        }
        Ok(())
    }

    fn mouse_scroll(&self, delta_v: i16, _delta_h: i16) -> Result<()> {
        // Moonlight sends multiples of 120 per wheel notch.
        let steps = (delta_v / 120).clamp(-127, 127) as i8;
        let wheel = if steps == 0 && delta_v != 0 {
            delta_v.signum() as i8
        } else {
            steps
        };
        if wheel == 0 {
            return Ok(());
        }
        let mut rel = self.m_rel.lock();
        let b = rel.1;
        rel.0.write_report(&[b, 0, 0, wheel as u8]);
        Ok(())
    }

    fn release_all(&self) -> Result<()> {
        {
            let mut kb = self.kb.lock();
            kb.1.clear();
            kb.0.write_report(&[0; 8]);
        }
        {
            let mut rel = self.m_rel.lock();
            rel.1 = 0;
            rel.0.write_report(&[0; 4]);
        }
        {
            let mut abs = self.m_abs.lock();
            abs.1 = 0;
            let [xl, xh] = abs.2.to_le_bytes();
            let [yl, yh] = abs.3.to_le_bytes();
            abs.0.write_report(&[0, xl, xh, yl, yh, 0]);
        }
        Ok(())
    }
}
