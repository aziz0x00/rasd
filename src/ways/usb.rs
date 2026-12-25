//! What is plugged into USB, and what it can do. A stick can say that it is a keyboard, and then
//! type commands.

use super::text;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    /// The numbers of its maker and model.
    pub id: String,
    pub serial: String,
    pub keyboard: bool,
    pub network: bool,
    pub storage: bool,
}

impl Device {
    /// What it can do that matters here.
    pub fn powers(&self) -> Vec<&'static str> {
        [(self.keyboard, "keyboard"), (self.network, "network adapter"), (self.storage, "storage")]
            .into_iter()
            .filter(|p| p.0)
            .map(|p| p.1)
            .collect()
    }
}

/// The places of what is plugged in, each with a number that is another after plugging it in again.
pub fn places(sys: &Path) -> Vec<(PathBuf, String)> {
    let all = fs::read_dir(sys.join("bus/usb/devices")).into_iter().flatten().flatten();
    // Those with a colon are parts of a device.
    let devices = all.filter(|e| !e.file_name().to_string_lossy().contains(':'));
    let mut all: Vec<_> = devices.map(|e| (e.path(), text(e.path().join("devnum")))).collect();
    all.sort();
    all
}

/// Reads one, unless it is already gone or a plain hub. One that calls itself a hub can still type.
pub fn read(sys: &Path, place: &Path) -> Option<Device> {
    const HUB: &str = "09";
    let (vendor, model) = (text(place.join("idVendor")), text(place.join("idProduct")));
    if vendor.is_empty() {
        return None;
    }
    let mut d = Device {
        name: [text(place.join("manufacturer")), text(place.join("product"))].join(" ").trim().to_string(),
        id: format!("{vendor}:{model}"),
        serial: text(place.join("serial")),
        keyboard: has_keyboard(sys, place),
        network: false,
        storage: false,
    };
    if d.name.is_empty() {
        d.name = "unnamed".into();
    }
    for part in fs::read_dir(place).into_iter().flatten().flatten() {
        if part.file_name().to_string_lossy().contains(':') {
            d.network |= part.path().join("net").is_dir();
            d.storage |= text(part.path().join("bInterfaceClass")) == "08";
        }
    }
    let hub = text(place.join("bDeviceClass")) == HUB;
    (!hub || !d.powers().is_empty()).then_some(d)
}

/// Whether it is a part of the computer, and not plugged in. Nothing if the firmware doesn't say.
pub fn built_in(place: &Path) -> Option<bool> {
    let place = fs::canonicalize(place).ok()?;
    // What hangs on something that can be unplugged can be unplugged as well.
    let mut on: Vec<String> = place.ancestors().map(|p| text(p.join("removable"))).take_while(|t| !t.is_empty()).collect();
    if on.iter().any(|t| t == "removable") {
        return Some(false);
    }
    (!on.is_empty() && on.swap_remove(0) == "fixed").then_some(true)
}

/// Whether the kernel made a keyboard of it, whatever it calls itself.
fn has_keyboard(sys: &Path, place: &Path) -> bool {
    let Ok(place) = fs::canonicalize(place) else { return false };
    let inputs = fs::read_dir(sys.join("class/input")).into_iter().flatten().flatten();
    let mut own = inputs.filter(|e| fs::canonicalize(e.path()).is_ok_and(|p| p.starts_with(&place)));
    own.any(|e| types(&text(e.path().join("capabilities/key"))))
}

/// Whether a list of keys has letters and enter. The last word holds the lowest 64 keys.
fn types(keys: &str) -> bool {
    const Q: u64 = 1 << 16;
    const ENTER: u64 = 1 << 28;
    const A: u64 = 1 << 30;
    const Z: u64 = 1 << 44;
    let low = keys.split(' ').next_back().and_then(|w| u64::from_str_radix(w, 16).ok()).unwrap_or(0);
    low & (Q | ENTER | A | Z) == Q | ENTER | A | Z
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn sees_a_stick_that_types() {
        let sys = std::env::temp_dir().join(format!("rasd-usb-{}", std::process::id()));
        let real = sys.join("devices/1-2");
        for (path, text) in [
            ("idVendor", "0951\n"), ("idProduct", "1666\n"), ("devnum", "7\n"), ("product", "Stick\n"), ("bDeviceClass", "00\n"),
            ("1-2:1.0/bInterfaceClass", "08\n"), ("1-2:1.1/bInterfaceClass", "03\n"),
            ("1-2:1.1/input/input9/capabilities/key", "10000 7 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe\n"),
        ] {
            fs::create_dir_all(real.join(path).parent().unwrap()).unwrap();
            fs::write(real.join(path), text).unwrap();
        }
        for d in ["bus/usb/devices", "class/input"] {
            fs::create_dir_all(sys.join(d)).unwrap();
        }
        symlink(&real, sys.join("bus/usb/devices/1-2")).unwrap();
        symlink(real.join("1-2:1.0"), sys.join("bus/usb/devices/1-2:1.0")).unwrap();
        symlink(real.join("1-2:1.1/input/input9"), sys.join("class/input/input9")).unwrap();
        let places = places(&sys);
        assert_eq!((places.len(), &*places[0].1), (1, "7"));
        let d = read(&sys, &places[0].0).unwrap();
        assert_eq!((&*d.name, &*d.id, d.powers()), ("Stick", "0951:1666", vec!["keyboard", "storage"]));
        assert_eq!(built_in(&places[0].0), None);
        for (own, hub, is) in [("fixed", "unknown", Some(true)), ("unknown", "unknown", None), ("unknown", "removable", Some(false))] {
            fs::write(real.join("removable"), own).unwrap();
            fs::write(sys.join("devices/removable"), hub).unwrap();
            assert_eq!(built_in(&places[0].0), is);
        }
        fs::write(real.join("bDeviceClass"), "09").unwrap();
        assert!(read(&sys, &places[0].0).is_some());
        fs::remove_dir_all(real.join("1-2:1.0")).unwrap();
        fs::remove_dir_all(real.join("1-2:1.1")).unwrap();
        assert_eq!(read(&sys, &places[0].0), None);
        fs::remove_dir_all(sys).unwrap();
        // A mouse has buttons only, and the power button is a single key.
        assert!(!types("1f0000 0 0 0 0") && !types("10000000000000 0") && !types(""));
    }
}
