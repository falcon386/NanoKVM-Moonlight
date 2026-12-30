//! Windows Virtual-Key (VK_*) to USB HID Keyboard Usage ID mapping table.
//! Used when Moonlight sends KEY_DOWN / KEY_UP events.

pub const MOD_LCTRL: u8 = 0x01;
pub const MOD_LSHIFT: u8 = 0x02;
pub const MOD_LALT: u8 = 0x04;
pub const MOD_LMETA: u8 = 0x08;
pub const MOD_RCTRL: u8 = 0x10;
pub const MOD_RSHIFT: u8 = 0x20;
pub const MOD_RALT: u8 = 0x40;
pub const MOD_RMETA: u8 = 0x80;

/// Returns `(modifier_bit, hid_usage)` for a Windows VK code.
/// Note: Moonlight sends `vk | 0x8000` or raw VK codes depending on client version;
/// callers should mask with `0xFF`.
pub fn vk_to_hid(vk: u16) -> (u8, u8) {
    let code = vk & 0xFF;
    match code {
        // Letters A-Z -> 0x04..=0x1D
        0x41..=0x5A => (0, (code - 0x41 + 0x04) as u8),
        // Digits 1-9 -> 0x1E..=0x26, 0 -> 0x27
        0x31..=0x39 => (0, (code - 0x31 + 0x1E) as u8),
        0x30 => (0, 0x27),

        // Control / navigation
        0x0D => (0, 0x28), // VK_RETURN
        0x1B => (0, 0x29), // VK_ESCAPE
        0x08 => (0, 0x2A), // VK_BACK
        0x09 => (0, 0x2B), // VK_TAB
        0x20 => (0, 0x2C), // VK_SPACE

        // Punctuation
        0xBD => (0, 0x2D), // VK_OEM_MINUS (- _)
        0xBB => (0, 0x2E), // VK_OEM_PLUS (= +)
        0xDB => (0, 0x2F), // VK_OEM_4 ([ {)
        0xDD => (0, 0x30), // VK_OEM_6 (] })
        0xDC => (0, 0x31), // VK_OEM_5 (\ |)
        0xBA => (0, 0x33), // VK_OEM_1 (; :)
        0xDE => (0, 0x34), // VK_OEM_7 (' ")
        0xC0 => (0, 0x35), // VK_OEM_3 (` ~)
        0xBC => (0, 0x36), // VK_OEM_COMMA (, <)
        0xBE => (0, 0x37), // VK_OEM_PERIOD (. >)
        0xBF => (0, 0x38), // VK_OEM_2 (/ ?)
        0x14 => (0, 0x39), // VK_CAPITAL (Caps Lock)

        // Function keys F1-F12 -> 0x3A..=0x45
        0x70..=0x7B => (0, (code - 0x70 + 0x3A) as u8),
        // F13-F24 -> 0x68..=0x73
        0x7C..=0x87 => (0, (code - 0x7C + 0x68) as u8),

        0x2C => (0, 0x46), // VK_SNAPSHOT (PrintScreen)
        0x91 => (0, 0x47), // VK_SCROLL (Scroll Lock)
        0x13 => (0, 0x48), // VK_PAUSE
        0x2D => (0, 0x49), // VK_INSERT
        0x24 => (0, 0x4A), // VK_HOME
        0x21 => (0, 0x4B), // VK_PRIOR (Page Up)
        0x2E => (0, 0x4C), // VK_DELETE
        0x23 => (0, 0x4D), // VK_END
        0x22 => (0, 0x4E), // VK_NEXT (Page Down)
        0x27 => (0, 0x4F), // VK_RIGHT
        0x25 => (0, 0x50), // VK_LEFT
        0x28 => (0, 0x51), // VK_DOWN
        0x26 => (0, 0x52), // VK_UP

        // Numpad
        0x90 => (0, 0x53), // VK_NUMLOCK
        0x6F => (0, 0x54), // VK_DIVIDE
        0x6A => (0, 0x55), // VK_MULTIPLY
        0x6D => (0, 0x56), // VK_SUBTRACT
        0x6B => (0, 0x57), // VK_ADD
        0x61..=0x69 => (0, (code - 0x61 + 0x59) as u8), // NUMPAD1-9
        0x60 => (0, 0x62), // NUMPAD0
        0x6E => (0, 0x63), // VK_DECIMAL

        0xE2 => (0, 0x64), // VK_OEM_102 (ISO backslash)
        0x5D => (0, 0x65), // VK_APPS (Menu)

        // Modifiers
        0xA2 => (MOD_LCTRL, 0),  // VK_LCONTROL
        0xA0 => (MOD_LSHIFT, 0), // VK_LSHIFT
        0xA4 => (MOD_LALT, 0),   // VK_LMENU
        0x5B => (MOD_LMETA, 0),  // VK_LWIN
        0xA3 => (MOD_RCTRL, 0),  // VK_RCONTROL
        0xA1 => (MOD_RSHIFT, 0), // VK_RSHIFT
        0xA5 => (MOD_RALT, 0),   // VK_RMENU
        0x5C => (MOD_RMETA, 0),  // VK_RWIN
        // Generic modifiers (fallback to left)
        0x11 => (MOD_LCTRL, 0),  // VK_CONTROL
        0x10 => (MOD_LSHIFT, 0), // VK_SHIFT
        0x12 => (MOD_LALT, 0),   // VK_MENU

        _ => (0, 0),
    }
}

/// Convert Moonlight modifier byte (bit0=Shift, bit1=Ctrl, bit2=Alt, bit3=Meta)
/// into USB HID modifier bitmask (only used if modifier keys weren't sent separately).
pub fn moonlight_mods_to_hid(mods: u8) -> u8 {
    let mut out = 0u8;
    if mods & 0x01 != 0 {
        out |= MOD_LSHIFT;
    }
    if mods & 0x02 != 0 {
        out |= MOD_LCTRL;
    }
    if mods & 0x04 != 0 {
        out |= MOD_LALT;
    }
    if mods & 0x08 != 0 {
        out |= MOD_LMETA;
    }
    out
}

/// Map ASCII char (for UTF8_TEXT_EVENT) to `(hid_modifier, hid_usage)` (US layout).
pub fn ascii_to_hid(ch: char) -> Option<(u8, u8)> {
    match ch {
        'a'..='z' => Some((0, (ch as u8 - b'a') + 0x04)),
        'A'..='Z' => Some((MOD_LSHIFT, (ch as u8 - b'A') + 0x04)),
        '1'..='9' => Some((0, (ch as u8 - b'1') + 0x1E)),
        '0' => Some((0, 0x27)),
        '!' => Some((MOD_LSHIFT, 0x1E)),
        '@' => Some((MOD_LSHIFT, 0x1F)),
        '#' => Some((MOD_LSHIFT, 0x20)),
        '$' => Some((MOD_LSHIFT, 0x21)),
        '%' => Some((MOD_LSHIFT, 0x22)),
        '^' => Some((MOD_LSHIFT, 0x23)),
        '&' => Some((MOD_LSHIFT, 0x24)),
        '*' => Some((MOD_LSHIFT, 0x25)),
        '(' => Some((MOD_LSHIFT, 0x26)),
        ')' => Some((MOD_LSHIFT, 0x27)),
        '\n' | '\r' => Some((0, 0x28)),
        '\t' => Some((0, 0x2B)),
        ' ' => Some((0, 0x2C)),
        '-' => Some((0, 0x2D)),
        '_' => Some((MOD_LSHIFT, 0x2D)),
        '=' => Some((0, 0x2E)),
        '+' => Some((MOD_LSHIFT, 0x2E)),
        '[' => Some((0, 0x2F)),
        '{' => Some((MOD_LSHIFT, 0x2F)),
        ']' => Some((0, 0x30)),
        '}' => Some((MOD_LSHIFT, 0x30)),
        '\\' => Some((0, 0x31)),
        '|' => Some((MOD_LSHIFT, 0x31)),
        ';' => Some((0, 0x33)),
        ':' => Some((MOD_LSHIFT, 0x33)),
        '\'' => Some((0, 0x34)),
        '"' => Some((MOD_LSHIFT, 0x34)),
        '`' => Some((0, 0x35)),
        '~' => Some((MOD_LSHIFT, 0x35)),
        ',' => Some((0, 0x36)),
        '<' => Some((MOD_LSHIFT, 0x36)),
        '.' => Some((0, 0x37)),
        '>' => Some((MOD_LSHIFT, 0x37)),
        '/' => Some((0, 0x38)),
        '?' => Some((MOD_LSHIFT, 0x38)),
        _ => None,
    }
}
