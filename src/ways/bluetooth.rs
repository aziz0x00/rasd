//! Whether Bluetooth is on, who can see it, and which devices are paired.

use crate::guard::json::walk;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Adapter {
    pub on: bool,
    /// Whether every device nearby can find it.
    pub visible: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub address: String,
    /// The address of the adapter that it is paired with.
    pub adapter: String,
    pub paired: bool,
    pub connected: bool,
    pub keyboard: bool,
}

/// The numbers of the adapters and of their connections: `hci0`, and `hci0:12` for one of those.
pub fn links() -> Vec<String> {
    let all = fs::read_dir("/sys/class/bluetooth").into_iter().flatten().flatten();
    let mut all: Vec<String> = all.map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    all.sort();
    all
}

#[repr(C)]
struct Address {
    family: libc::sa_family_t,
    device: u16,
    channel: u16,
}

/// Asks the kernel about an adapter. It lets everyone read this, and only root change it.
pub fn adapter(number: u16) -> io::Result<Adapter> {
    const HCI: i32 = 1;
    const NO_DEVICE: u16 = 0xffff;
    const CONTROL: u16 = 3;
    const READ_INFO: u16 = 4;
    const COMPLETE: u16 = 1;
    const STATUS: u16 = 2;
    // SAFETY: a new descriptor that nothing else owns, once checked.
    let fd = unsafe {
        let fd = libc::socket(libc::AF_BLUETOOTH, libc::SOCK_RAW | libc::SOCK_CLOEXEC, HCI);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };
    let address = Address { family: libc::AF_BLUETOOTH as _, device: NO_DEVICE, channel: CONTROL };
    let mut ask = [0u8; 6];
    ask[..2].copy_from_slice(&READ_INFO.to_le_bytes());
    ask[2..4].copy_from_slice(&number.to_le_bytes());
    // SAFETY: the address and the message are valid for the sizes given.
    let sent = unsafe {
        libc::bind(fd.as_raw_fd(), (&raw const address).cast(), size_of::<Address>() as u32) == 0
            && libc::send(fd.as_raw_fd(), ask.as_ptr().cast(), ask.len(), 0) == ask.len() as isize
    };
    if !sent {
        return Err(io::Error::last_os_error());
    }
    // News for everyone can come before the answer.
    for _ in 0..20 {
        let mut ready = libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let mut buf = [0u8; 1024];
        // SAFETY: one valid entry, and a buffer that is valid for its length.
        let n = unsafe {
            if libc::poll(&mut ready, 1, 500) <= 0 {
                break;
            }
            libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
        };
        let Some(answer) = buf.get(..n.max(0) as usize) else { break };
        let at = |i: usize| answer.get(i..i + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        if at(6) != Some(READ_INFO) || at(2) != Some(number) {
            continue;
        }
        return match (at(0), read(answer)) {
            (Some(COMPLETE), Some(a)) => Ok(a),
            (Some(COMPLETE | STATUS), _) => Err(io::ErrorKind::Other.into()),
            _ => continue,
        };
    }
    Err(io::ErrorKind::TimedOut.into())
}

fn read(answer: &[u8]) -> Option<Adapter> {
    // After the header, the command and its state: address, version, maker, what it could do.
    const SETTINGS: usize = 6 + 3 + 6 + 1 + 2 + 4;
    if answer[8] != 0 {
        return None;
    }
    let now = u32::from_le_bytes(*answer.get(SETTINGS..)?.first_chunk()?);
    Some(Adapter { on: now & 1 != 0, visible: now & 1 != 0 && now & 8 != 0 })
}

/// Whether the service runs that keeps the list of paired devices.
pub fn has_service() -> bool {
    Path::new("/sys/fs/cgroup/system.slice/bluetooth.service").exists()
}

/// The addresses of the adapters that the Bluetooth service uses, and the devices it knows.
/// Nothing if it doesn't answer.
pub fn devices() -> Option<(Vec<String>, Vec<Device>)> {
    let out = Command::new("busctl")
        // It must not be started by being asked.
        .args(["--system", "--json=short", "--auto-start=no", "--timeout=2", "call", "org.bluez", "/"])
        .args(["org.freedesktop.DBus.ObjectManager", "GetManagedObjects"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status.success().then(|| read_devices(&String::from_utf8_lossy(&out.stdout)))
}

fn read_devices(json: &str) -> (Vec<String>, Vec<Device>) {
    let mut adapters: BTreeMap<String, String> = BTreeMap::new();
    let mut all: BTreeMap<String, Device> = BTreeMap::new();
    walk(json, &mut |way, value| {
        let [_, _, object, interface, field, data] = way else { return };
        if interface == "org.bluez.Adapter1" && field == "Address" && data == "data" {
            adapters.insert(object.clone(), value.into());
        }
        if interface != "org.bluez.Device1" || data != "data" {
            return;
        }
        let d = all.entry(object.clone()).or_default();
        match field.as_str() {
            "Address" => d.address = value.into(),
            // The adapter's name in the list, until all are known.
            "Adapter" => d.adapter = value.into(),
            "Alias" => d.name = value.into(),
            "Paired" => d.paired = value == "true",
            "Connected" => d.connected = value == "true",
            "Icon" => d.keyboard = value == "input-keyboard",
            _ => {}
        }
    });
    // Those only seen nearby are in the list, too.
    let mut all: Vec<Device> = all.into_values().filter(|d| d.paired || d.connected).collect();
    for d in &mut all {
        d.adapter = adapters.get(&d.adapter).cloned().unwrap_or_default();
    }
    (adapters.into_values().collect(), all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_state() {
        let mut answer = [0u8; 280];
        answer[22] = 0x80;
        assert_eq!(read(&answer), Some(Adapter::default()));
        answer[22] = 0x81;
        assert_eq!(read(&answer), Some(Adapter { on: true, visible: false }));
        answer[22] = 0x8b;
        assert_eq!(read(&answer), Some(Adapter { on: true, visible: true }));
        assert_eq!(read(&answer[..20]), None);
    }

    #[test]
    fn reads_devices_of_bluez() {
        let json = r#"{"type":"a{oa{sa{sv}}}","data":[{"/org/bluez/hci0":{"org.bluez.Adapter1":{"Address":{"type":"s","data":"00:00:00:00:00:01"},"Powered":{"type":"b","data":true}}},
            "/org/bluez/hci0/dev_AA":{"org.bluez.Device1":{"Address":{"type":"s","data":"AA:BB:CC:DD:EE:FF"},"Alias":{"type":"s","data":"K380"},"Icon":{"type":"s","data":"input-keyboard"},"Adapter":{"type":"o","data":"/org/bluez/hci0"},"Paired":{"type":"b","data":true},"Connected":{"type":"b","data":false},"UUIDs":{"type":"as","data":["0000"]}}},
            "/org/bluez/hci0/dev_11":{"org.bluez.Device1":{"Address":{"type":"s","data":"11:22"},"Alias":{"type":"s","data":"TV"},"Paired":{"type":"b","data":false},"Connected":{"type":"b","data":false}}}}]}"#;
        let want = Device { name: "K380".into(), address: "AA:BB:CC:DD:EE:FF".into(), adapter: "00:00:00:00:00:01".into(), paired: true, connected: false, keyboard: true };
        assert_eq!(read_devices(json), (vec!["00:00:00:00:00:01".to_string()], vec![want]));
    }
}
