//! Counts network use inside the kernel.
//!
//! The programs run when a system call has just sent or received data, while the process
//! that made it is still the current one. They count what programs send and receive, so packet
//! headers and repeated packets are left out. They see addresses and sizes, never contents.

use super::{APP_KEY, APP_VALUE, APPS, PEER_KEY, PEER_VALUE, app_pin, peer_pin};
use crate::kernel::asm::*;
use crate::kernel::bpf::{self, When};
use crate::kernel::btf::{Btf, Func};
use crate::kernel::{Error, Part};
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    Received,
    Sent,
    /// A connection from outside was accepted.
    Accepted,
}
use Way::*;

struct Hook {
    func: &'static str,
    way: Way,
    udp: bool,
    /// Whether some kernels do without it.
    optional: bool,
}

const fn hook(func: &'static str, way: Way, udp: bool, optional: bool) -> Hook {
    Hook { func, way, udp, optional }
}

/// All of them are reached through tables of functions, so the compiler can't have merged them
/// into their callers, where they couldn't be hooked.
const HOOKS: [Hook; 9] = [
    hook("tcp_sendmsg", Sent, false, false),
    // What `sendfile` used before Linux 6.5.
    hook("tcp_sendpage", Sent, false, true),
    hook("tcp_recvmsg", Received, false, false),
    hook("tcp_splice_read", Received, false, false),
    hook("inet_csk_accept", Accepted, false, false),
    hook("udp_sendmsg", Sent, true, false),
    hook("udp_recvmsg", Received, true, false),
    // Missing if the kernel was built without IPv6.
    hook("udpv6_sendmsg", Sent, true, true),
    hook("udpv6_recvmsg", Received, true, true),
];

/// Where this kernel keeps what the programs read.
struct Offsets {
    socket_sk: i16,
    family: i16,
    remote_port: i16,
    local_port: i16,
    remote4: i16,
    local4: i16,
    remote6: i16,
    local6: i16,
    msg_name: i16,
    leader: i16,
    parent: i16,
    tgid: i16,
    start: i16,
    comm: i16,
}

impl Offsets {
    fn find(btf: &Btf) -> Result<Self, Error> {
        let at = |structure: &str, member: &str| crate::kernel::offset(btf, structure, member);
        Ok(Offsets {
            socket_sk: at("socket", "sk")?,
            family: at("sock", "__sk_common.skc_family")?,
            remote_port: at("sock", "__sk_common.skc_dport")?,
            local_port: at("sock", "__sk_common.skc_num")?,
            remote4: at("sock", "__sk_common.skc_daddr")?,
            local4: at("sock", "__sk_common.skc_rcv_saddr")?,
            remote6: at("sock", "__sk_common.skc_v6_daddr")?,
            local6: at("sock", "__sk_common.skc_v6_rcv_saddr")?,
            msg_name: at("msghdr", "msg_name")?,
            leader: at("task_struct", "group_leader")?,
            parent: at("task_struct", "real_parent")?,
            tgid: at("task_struct", "tgid")?,
            start: at("task_struct", "start_boottime")?,
            comm: at("task_struct", "comm")?,
        })
    }
}

const AF_INET: u32 = libc::AF_INET as u32;
const AF_INET6: u32 = libc::AF_INET6 as u32;
/// The middle of an IPv4 address written as an IPv6 one, `::ffff:1.2.3.4`.
const MAPPED: u32 = u32::from_ne_bytes([0, 0, 0xff, 0xff]);

// The stack. The layouts of keys and values are read again in `counters.rs`.
const PEER: i16 = -(PEER_KEY as i16);
const ADDR: i16 = PEER + 16;
const APP: i16 = PEER - APP_KEY as i16;
const VALUE: i16 = APP - APP_VALUE as i16;
const NAME: i16 = VALUE - 32;

fn program(hook: &Hook, f: Func, o: &Offsets, apps: &OwnedFd, peers: &OwnedFd, accepted: &OwnedFd) -> Vec<[u8; 8]> {
    let mut a = Asm::default();
    let out = a.label();
    let result = 8 * f.args as i16;

    // R7 is the socket, and R8 the number of bytes.
    a.copy(R6, R1);
    if hook.way == Accepted {
        a.load(U64, R7, R6, result);
        a.if_zero(R7, out);
        a.set(R8, 0);
        // Notes the listening port with the socket, so that its traffic counts as incoming from
        // now on. The socket itself forgets the port when it closes.
        a.load(U64, R1, R6, 0);
        a.load(U16, R1, R1, o.local_port);
        a.store(U32, FP, NAME, R1);
        a.map(R1, accepted.as_raw_fd());
        a.copy(R2, R7);
        a.copy(R3, FP);
        a.add(R3, NAME as i32);
        a.set(R4, 1);
        a.call(Helper::SkStorageGet);
    } else {
        a.load(U64, R8, R6, result);
        a.sign_extend(R8);
        a.if_not_positive(R8, out);
        a.load(U64, R7, R6, 0);
        if hook.func == "tcp_splice_read" {
            a.load(U64, R7, R7, o.socket_sk);
            a.if_zero(R7, out);
        } else if hook.way == Received {
            // Looking without taking would count the same bytes twice, and errors aren't data.
            a.load(U64, R1, R6, 24);
            a.if_any_bit(R1, libc::MSG_PEEK | libc::MSG_ERRQUEUE, out);
        }
    }

    // Who is at the other end.
    a.store_value(U64, FP, ADDR, 0);
    a.store_value(U64, FP, ADDR + 8, 0);
    let known = a.label();
    if hook.udp {
        // Sockets without a fixed other end have it in the message.
        let fixed = a.label();
        let six = a.label();
        a.store_value(U64, FP, NAME, 0);
        a.store_value(U64, FP, NAME + 8, 0);
        a.store_value(U64, FP, NAME + 16, 0);
        a.load(U64, R1, R6, 8);
        a.load(U64, R3, R1, o.msg_name);
        a.if_zero(R3, fixed);
        a.copy(R1, FP);
        a.add(R1, NAME as i32);
        a.set(R2, 24);
        a.call(Helper::ProbeReadKernel);
        a.load(U16, R2, FP, NAME);
        a.load(U16, R9, FP, NAME + 2);
        a.if_u32_is(R2, AF_INET6, six);
        a.if_u32_is_not(R2, AF_INET, fixed);
        a.load(U32, R1, FP, NAME + 4);
        a.store_value(U32, FP, ADDR + 8, MAPPED as i32);
        a.store(U32, FP, ADDR + 12, R1);
        a.jump(known);
        a.place(six);
        a.load(U64, R1, FP, NAME + 8);
        a.load(U64, R2, FP, NAME + 16);
        a.store(U64, FP, ADDR, R1);
        a.store(U64, FP, ADDR + 8, R2);
        a.jump(known);
        a.place(fixed);
    }
    let six = a.label();
    a.load(U16, R9, R7, o.remote_port);
    a.load(U16, R1, R7, o.family);
    a.if_u32_is(R1, AF_INET6, six);
    a.if_u32_is_not(R1, AF_INET, out);
    a.load(U32, R1, R7, o.remote4);
    a.load(U32, R2, R7, o.local4);
    a.store_value(U32, FP, ADDR + 8, MAPPED as i32);
    a.store(U32, FP, ADDR + 12, R1);
    let unset = a.label();
    a.if_zero(R1, unset);
    // The same address at both ends is this computer talking to itself.
    a.if_same(R1, R2, out);
    a.jump(known);
    a.place(unset);
    // The program didn't ask who sent this, but only this computer can reach such a socket.
    a.load(U8, R1, R7, o.local4);
    a.if_u32_is(R1, 127, out);
    a.jump(known);
    a.place(six);
    for (to, from) in [(ADDR, o.remote6), (NAME, o.local6)] {
        a.copy(R1, FP);
        a.add(R1, to as i32);
        a.set(R2, 16);
        a.copy(R3, R7);
        a.add(R3, from as i32);
        a.call(Helper::ProbeReadKernel);
    }
    for i in [0, 8] {
        a.load(U64, R1, FP, ADDR + i);
        a.load(U64, R2, FP, NAME + i);
        a.if_different(R1, R2, known);
    }
    // Two unset addresses are equal as well, but say nothing.
    a.load(U32, R1, FP, ADDR + 12);
    a.if_not_zero(R1, out);
    a.place(known);

    // Leave out `127.0.0.0/8` and `::1`.
    let remote = a.label();
    let not4 = a.label();
    a.load(U64, R1, FP, ADDR);
    a.if_not_zero(R1, remote);
    a.load(U32, R1, FP, ADDR + 8);
    a.if_u32_is_not(R1, MAPPED, not4);
    if hook.func == "udpv6_sendmsg" {
        // It hands these to `udp_sendmsg`, which counts them.
        a.jump(out);
    } else {
        a.load(U8, R1, FP, ADDR + 12);
        a.if_u32_is(R1, 127, out);
        a.jump(remote);
    }
    a.place(not4);
    a.if_not_zero(R1, remote);
    a.load(U32, R1, FP, ADDR + 12);
    a.if_u32_is(R1, u32::from_ne_bytes([0, 0, 0, 1]), out);
    a.place(remote);

    // The service's port: ours for incoming connections, and theirs for others.
    a.swap_network_u16(R9);
    a.store_value(U8, FP, PEER + 6, hook.udp as i32);
    a.store_value(U8, FP, PEER + 7, 0);
    if !hook.udp {
        let outgoing = a.label();
        a.map(R1, accepted.as_raw_fd());
        a.copy(R2, R7);
        a.set(R3, 0);
        a.set(R4, 0);
        a.call(Helper::SkStorageGet);
        a.if_zero(R0, outgoing);
        a.load(U32, R9, R0, 0);
        a.store_value(U8, FP, PEER + 7, 1);
        a.place(outgoing);
    }
    a.store(U16, FP, PEER + 4, R9);

    // Which process. R6 is its main thread from here on.
    a.call(Helper::CurrentTask);
    a.load(U64, R6, R0, o.leader);
    a.load(U64, R9, R6, o.start);
    a.call(Helper::CurrentPidTgid);
    a.shift_right(R0, 32);
    a.store(U32, FP, PEER, R0);
    a.store(U64, FP, PEER + 8, R9);
    a.store(U32, FP, APP, R0);
    a.store_value(U32, FP, APP + 4, 0);
    a.store(U64, FP, APP + 8, R9);

    let column = if hook.way == Sent { 8 } else { 0 };
    count(&mut a, peers, PEER, column, |a| {
        a.store_value(U64, FP, VALUE, 0);
        a.store_value(U64, FP, VALUE + 8, 0);
    });
    const { assert!(PEER_VALUE == 16) };
    count(&mut a, apps, APP, column, |a| {
        a.store_value(U64, FP, VALUE, 0);
        a.store_value(U64, FP, VALUE + 8, 0);
        // A process may end before anyone looks at it, so note where it came from.
        a.copy(R1, R6);
        for i in 0..4 {
            a.load(U64, R1, R1, o.parent);
            a.load(U32, R2, R1, o.tgid);
            a.store(U32, FP, VALUE + 16 + 4 * i, R2);
        }
        a.copy(R1, FP);
        a.add(R1, (VALUE + 32) as i32);
        a.set(R2, 16);
        a.copy(R3, R6);
        a.add(R3, o.comm as i32);
        a.call(Helper::ProbeReadKernel);
    });
    a.place(out);
    a.set(R0, 0);
    a.exit();
    a.finish()
}

/// Adds the bytes in `R8` to a table's entry. `fill` prepares a new one at `VALUE`.
fn count(a: &mut Asm, map: &OwnedFd, key: i16, column: i16, fill: impl FnOnce(&mut Asm)) {
    let (found, done) = (a.label(), a.label());
    let lookup = |a: &mut Asm| {
        a.map(R1, map.as_raw_fd());
        a.copy(R2, FP);
        a.add(R2, key as i32);
    };
    lookup(a);
    a.call(Helper::MapLookup);
    a.if_not_zero(R0, found);
    fill(a);
    lookup(a);
    a.copy(R3, FP);
    a.add(R3, VALUE as i32);
    // Only if another thread hasn't just added it.
    a.set(R4, 1);
    a.call(Helper::MapUpdate);
    lookup(a);
    a.call(Helper::MapLookup);
    a.if_zero(R0, done);
    a.place(found);
    a.atomic_add(R0, column, R8);
    a.place(done);
}

/// Starts counting.
pub fn load(btf: &Btf) -> Result<Part, Error> {
    let offsets = Offsets::find(btf)?;
    let funcs = btf.funcs(&HOOKS.map(|h| h.func));

    // Before Linux 6.16, every processor sets 128 entries aside for itself. In a table too small
    // for that, entries are lost while there is still room.
    let entries = APPS.max(256 * processors());
    let apps = bpf::create_table("rasd_apps", APP_KEY, APP_VALUE, entries as u32)?;
    let peers = bpf::create_table("rasd_peers", PEER_KEY, PEER_VALUE, 2 * entries as u32)?;
    let accepted = bpf::create_socket_storage("rasd_accepted")?;
    let mut links = Vec::new();
    for hook in &HOOKS {
        let Some(func) = funcs.get(hook.func) else {
            if hook.optional {
                continue;
            }
            return Err(Error::Unsupported(format!("it has no {}", hook.func)));
        };
        let code = program(hook, *func, &offsets, &apps, &peers, &accepted);
        links.push((hook.func, bpf::attach(hook.func, &code, When::Exit(func.id))?));
    }
    let name = |p: std::path::PathBuf| p.file_name().unwrap_or_default().to_owned();
    let at = Path::new("");
    Ok(Part { links, maps: vec![(name(peer_pin(at)), peers), (name(app_pin(at)), apps)] })
}

/// How many processors there can be, including ones that aren't plugged in.
fn processors() -> usize {
    let text = fs::read_to_string("/sys/devices/system/cpu/possible").unwrap_or_default();
    // Such as `0-11`.
    let last = text.trim().rsplit(['-', ',']).next().and_then(|n| n.parse::<usize>().ok());
    last.map_or(1, |n| n + 1).min(1 << 16)
}
