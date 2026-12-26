//! Just enough of an assembler to write small kernel programs without a compiler for them.

/// Registers. The kernel passes the context in `R1`, results come back in `R0`, calls keep only
/// `R6` to `R9`, and `FP` is the end of a 512-byte stack.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Reg {
    R0 = 0, R1 = 1, R2 = 2, R3 = 3, R4 = 4, R6 = 6, R7 = 7, R8 = 8, R9 = 9, FP = 10,
}
pub use Reg::*;

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Size {
    U32 = 0x00,
    U16 = 0x08,
    U8 = 0x10,
    U64 = 0x18,
}
pub use Size::*;

/// Kernel functions that programs may call.
#[derive(Clone, Copy)]
pub enum Helper {
    MapLookup = 1,
    MapUpdate = 2,
    KtimeGetNs = 5,
    CurrentPidTgid = 14,
    CurrentUidGid = 15,
    SkStorageGet = 107,
    ProbeReadKernel = 113,
    ProbeReadUserStr = 114,
    ProbeReadKernelStr = 115,
    CurrentTask = 158,
    KtimeGetTaiNs = 208,
}

#[derive(Clone, Copy)]
pub struct Label(usize);

#[derive(Default)]
pub struct Asm {
    code: Vec<[u8; 8]>,
    labels: Vec<Option<usize>>,
    jumps: Vec<(usize, Label)>,
}

impl Asm {
    fn put(&mut self, op: u8, dst: Reg, src: u8, off: i16, imm: i32) {
        let (dst, [o0, o1], [i0, i1, i2, i3]) = (dst as u8, off.to_ne_bytes(), imm.to_ne_bytes());
        let regs = if cfg!(target_endian = "little") { src << 4 | dst } else { dst << 4 | src };
        self.code.push([op, regs, o0, o1, i0, i1, i2, i3]);
    }

    pub fn label(&mut self) -> Label {
        self.labels.push(None);
        Label(self.labels.len() - 1)
    }

    /// Makes a label stand for the next instruction.
    pub fn place(&mut self, l: Label) {
        self.labels[l.0] = Some(self.code.len());
    }

    pub fn load(&mut self, size: Size, dst: Reg, src: Reg, off: i16) {
        self.put(0x61 | size as u8, dst, src as u8, off, 0);
    }
    pub fn store(&mut self, size: Size, dst: Reg, off: i16, src: Reg) {
        self.put(0x63 | size as u8, dst, src as u8, off, 0);
    }
    pub fn store_value(&mut self, size: Size, dst: Reg, off: i16, value: i32) {
        self.put(0x62 | size as u8, dst, 0, off, value);
    }
    /// Adds to memory in one step that other processors can't interrupt.
    pub fn atomic_add(&mut self, dst: Reg, off: i16, src: Reg) {
        self.put(0xdb, dst, src as u8, off, 0);
    }
    /// The same, and `src` becomes what was there before.
    pub fn atomic_fetch_add(&mut self, dst: Reg, off: i16, src: Reg) {
        self.put(0xdb, dst, src as u8, off, 1);
    }
    /// Keeps only the given bits.
    pub fn mask(&mut self, dst: Reg, bits: i32) {
        self.put(0x57, dst, 0, 0, bits);
    }
    pub fn copy(&mut self, dst: Reg, src: Reg) {
        self.put(0xbf, dst, src as u8, 0, 0);
    }
    pub fn set(&mut self, dst: Reg, value: i32) {
        self.put(0xb7, dst, 0, 0, value);
    }
    pub fn add(&mut self, dst: Reg, value: i32) {
        self.put(0x07, dst, 0, 0, value);
    }
    pub fn add_other(&mut self, dst: Reg, src: Reg) {
        self.put(0x0f, dst, src as u8, 0, 0);
    }
    pub fn subtract_other(&mut self, dst: Reg, src: Reg) {
        self.put(0x1f, dst, src as u8, 0, 0);
    }
    pub fn divide(&mut self, dst: Reg, by: i32) {
        self.put(0x37, dst, 0, 0, by);
    }
    pub fn shift_right(&mut self, dst: Reg, bits: i32) {
        self.put(0x77, dst, 0, 0, bits);
    }
    /// Widens a signed 32-bit number to 64 bits.
    pub fn sign_extend(&mut self, dst: Reg) {
        self.put(0x67, dst, 0, 0, 32);
        self.put(0xc7, dst, 0, 0, 32);
    }
    /// Turns a 16-bit number from network order into the processor's.
    pub fn swap_network_u16(&mut self, dst: Reg) {
        self.put(0xdc, dst, 0, 0, 16);
    }

    fn jump_if(&mut self, op: u8, a: Reg, b: u8, value: i32, to: Label) {
        self.jumps.push((self.code.len(), to));
        self.put(op, a, b, 0, value);
    }
    pub fn jump(&mut self, to: Label) {
        self.jump_if(0x05, R0, 0, 0, to);
    }
    pub fn if_zero(&mut self, a: Reg, to: Label) {
        self.jump_if(0x15, a, 0, 0, to);
    }
    pub fn if_not_zero(&mut self, a: Reg, to: Label) {
        self.jump_if(0x55, a, 0, 0, to);
    }
    pub fn if_not_positive(&mut self, a: Reg, to: Label) {
        self.jump_if(0xd5, a, 0, 0, to);
    }
    pub fn if_any_bit(&mut self, a: Reg, bits: i32, to: Label) {
        self.jump_if(0x45, a, 0, bits, to);
    }
    /// Compares the lower 32 bits.
    pub fn if_u32_is(&mut self, a: Reg, value: u32, to: Label) {
        self.jump_if(0x16, a, 0, value as i32, to);
    }
    pub fn if_u32_is_not(&mut self, a: Reg, value: u32, to: Label) {
        self.jump_if(0x56, a, 0, value as i32, to);
    }
    pub fn if_same(&mut self, a: Reg, b: Reg, to: Label) {
        self.jump_if(0x1d, a, b as u8, 0, to);
    }
    pub fn if_different(&mut self, a: Reg, b: Reg, to: Label) {
        self.jump_if(0x5d, a, b as u8, 0, to);
    }

    pub fn call(&mut self, f: Helper) {
        self.put(0x85, R0, 0, 0, f as i32);
    }
    /// Loads a map, given its descriptor.
    pub fn map(&mut self, dst: Reg, fd: i32) {
        self.put(0x18, dst, 1, 0, fd);
        self.code.push([0; 8]);
    }
    pub fn exit(&mut self) {
        self.put(0x95, R0, 0, 0, 0);
    }

    pub fn finish(mut self) -> Vec<[u8; 8]> {
        for (at, to) in self.jumps {
            let to = self.labels[to.0].expect("every label is placed");
            let off = (to as i64 - at as i64 - 1) as i16;
            self.code[at][2..4].copy_from_slice(&off.to_ne_bytes());
        }
        self.code
    }
}
