//! The log and crash information `brcmfmac` can read from our memory.
//!
//! The driver finds [`Shared`] through the last word of RAM. `modprobe brcmfmac
//! debug=0x100000` prints the log to the kernel log.

use crate::boot::read_pmccntr;
use crate::mmio::{shared_publish, shared_read, shared_write};
use core::cell::UnsafeCell;
use core::fmt;
use zerocopy::{FromBytes, Immutable, IntoBytes};

const LAST_WORD_OF_RAM: usize = 0x0025_FFFC;
const LOG_LEN: usize = 2048;

/// `sdpcm_shared_le`
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Shared {
    flags: u32,
    trap: u32,
    assert_expression: u32,
    assert_file: u32,
    assert_line: u32,
    console: u32,
    message_trace: u32,
    tag: [u8; 32],
    breakpoint: u32,
}

/// `rte_console`, without the input line behind it.
#[derive(FromBytes, IntoBytes, Immutable)]
#[repr(C)]
struct Console {
    input: u32,
    output: u32,
    log: u32,
    log_len: u32,
    log_index: u32,
    log_compat: u32,
}

/// `brcmf_trap_info`
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Trap {
    pub kind: u32,
    pub pc: u32,
    pub cpsr: u32,
    pub spsr: u32,
    /// Not recorded.
    pub r0_to_r13: [u32; 14],
    pub lr: u32,
    pub current_pc: u32,
}

/// Memory the host reads. It gets wrong bytes if it starts at an unaligned address.
#[repr(C, align(4))]
struct Memory<T>(UnsafeCell<T>);

// One core, and nothing here runs from an interrupt.
unsafe impl<T> Sync for Memory<T> {}

static SHARED: Memory<Shared> = Memory(UnsafeCell::new(Shared {
    flags: 0,
    trap: 0,
    assert_expression: 0,
    assert_file: 0,
    assert_line: 0,
    console: 0,
    message_trace: 0,
    tag: [0; 32],
    breakpoint: 0,
}));
static CONSOLE: Memory<Console> = Memory(UnsafeCell::new(Console {
    input: 0,
    output: 0,
    log: 0,
    log_len: 0,
    log_index: 0,
    log_compat: 0,
}));
static TRAP: Memory<Trap> = Memory(UnsafeCell::new(Trap {
    kind: 0,
    pc: 0,
    cpsr: 0,
    spsr: 0,
    r0_to_r13: [0; 14],
    lr: 0,
    current_pc: 0,
}));
static LOG: Memory<[u8; LOG_LEN]> = Memory(UnsafeCell::new([0; LOG_LEN]));

const VERSION: u32 = 3;

/// Makes the log visible to the host.
pub fn publish() {
    let (shared, console) = (SHARED.0.get(), CONSOLE.0.get());
    // Volatile, because only the host reads these.
    unsafe {
        shared_write(&raw mut (*console).log, LOG.0.get() as u32);
        shared_write(&raw mut (*console).log_len, LOG_LEN as u32);
        shared_write(&raw mut (*shared).console, console as u32);
        shared_write(&raw mut (*shared).flags, VERSION);
        shared_publish(LAST_WORD_OF_RAM as *mut u32, shared as u32);
    }
}

/// Tells the host where to find `trap`.
pub fn publish_trap(trap: Trap) {
    const HAS_TRAP: u32 = 0x400;
    let shared = SHARED.0.get();
    unsafe {
        shared_write(TRAP.0.get(), trap);
        shared_write(&raw mut (*shared).trap, TRAP.0.get() as u32);
        shared_publish(&raw mut (*shared).flags, VERSION | HAS_TRAP);
    }
}

struct Writer;

impl fmt::Write for Writer {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let console = CONSOLE.0.get();
        let mut index = unsafe { shared_read(&raw const (*console).log_index) } as usize;
        for &byte in text.as_bytes() {
            unsafe { shared_write(LOG.0.get().cast::<u8>().add(index), byte) };
            index = (index + 1) % LOG_LEN;
        }
        unsafe { shared_publish(&raw mut (*console).log_index, index as u32) };
        Ok(())
    }
}

pub fn write_line(line: fmt::Arguments<'_>) {
    use fmt::Write;
    // `Writer` never fails.
    let _ = writeln!(Writer, "{:08x} {line}", read_pmccntr());
}

/// Writes a line to the log `brcmfmac` can show.
#[macro_export]
macro_rules! log {
    ($($part:tt)*) => {
        $crate::console::write_line(format_args!($($part)*))
    };
}
