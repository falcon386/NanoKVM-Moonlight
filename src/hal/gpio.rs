use super::{GpioController, PowerAction, PowerLedStatus};
use anyhow::{anyhow, Context, Result};
use std::fs;
use std::path::Path;
use std::time::Duration;

const HW_VERSION_FILE: &str = "/etc/kvm/hw";

pub struct SysfsGpio {
    hw_version: String,
    power_path: &'static str,
    reset_path: &'static str,
    pwr_led_path: &'static str,
    hdd_led_path: Option<&'static str>,
}

impl SysfsGpio {
    pub fn detect() -> Self {
        let raw = fs::read_to_string(HW_VERSION_FILE).unwrap_or_else(|_| "beta".to_string());
        let ver = raw.trim().to_ascii_lowercase();
        match ver.as_str() {
            "alpha" => Self {
                hw_version: "alpha".to_string(),
                power_path: "/sys/class/gpio/gpio503/value",
                reset_path: "/sys/class/gpio/gpio507/value",
                pwr_led_path: "/sys/class/gpio/gpio504/value",
                hdd_led_path: Some("/sys/class/gpio/gpio505/value"),
            },
            "pcie" => Self {
                hw_version: "pcie".to_string(),
                power_path: "/sys/class/gpio/gpio503/value",
                reset_path: "/sys/class/gpio/gpio505/value",
                pwr_led_path: "/sys/class/gpio/gpio504/value",
                hdd_led_path: None,
            },
            _ => Self {
                hw_version: "beta".to_string(),
                power_path: "/sys/class/gpio/gpio503/value",
                reset_path: "/sys/class/gpio/gpio505/value",
                pwr_led_path: "/sys/class/gpio/gpio504/value",
                hdd_led_path: None,
            },
        }
    }

    fn read_bool(path: &str) -> bool {
        if !Path::new(path).exists() {
            return false;
        }
        fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    fn pulse(path: &str, duration: Duration) -> Result<()> {
        if !Path::new(path).exists() {
            return Err(anyhow!("GPIO path {path} does not exist"));
        }
        fs::write(path, b"1").with_context(|| format!("write 1 to {path}"))?;
        std::thread::sleep(duration);
        fs::write(path, b"0").with_context(|| format!("write 0 to {path}"))?;
        Ok(())
    }
}

impl GpioController for SysfsGpio {
    fn status(&self) -> PowerLedStatus {
        PowerLedStatus {
            hw_version: self.hw_version.clone(),
            pwr_led: Self::read_bool(self.pwr_led_path),
            hdd_led: self.hdd_led_path.map(Self::read_bool).unwrap_or(false),
        }
    }

    fn trigger(&self, action: PowerAction) -> Result<()> {
        match action {
            PowerAction::PowerShort => Self::pulse(self.power_path, Duration::from_millis(500)),
            PowerAction::PowerLong => Self::pulse(self.power_path, Duration::from_millis(5000)),
            PowerAction::Reset => Self::pulse(self.reset_path, Duration::from_millis(500)),
        }
    }
}
