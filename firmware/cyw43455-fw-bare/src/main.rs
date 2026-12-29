#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr;
use cyw43455_fw::telemetry::{CoreInfo, LOG_CAP, MAX_CORES, TELEMETRY_ADDR, TELEMETRY_MAGIC, Telemetry};
use cyw43455_regs::{DmpAddr, DmpCompA, DmpCompB, DmpDesc, chipcommon, sdio};
use tock_registers::LocalRegisterCopy;
use zerocopy::little_endian::{U32, U64};

const STACK_TOP: u32 = 0x0026_0000;

global_asm!(
    // 8 Thumb-2 branch vectors at 0x00198000.
    // Entry 0 (copied to 0x00000000 by the SDIO loader) is b.w 0x00198080
    // (0xF198 0xB83E) so CR4 resets straight into `_start` with zero ROM calls.
    ".section .vectors, \"ax\"",
    ".align 2",
    ".thumb",
    ".global _vectors",
    "_vectors:",
    ".short 0xF198, 0xB83E", // Reset -> 0x00198080 (_start)
    ".short 0xF198, 0xB83C", // Undef
    ".short 0xF198, 0xB83A", // SVC
    ".short 0xF198, 0xB838", // Prefetch Abort
    ".short 0xF198, 0xB836", // Data Abort
    ".short 0xF198, 0xB834", // Reserved
    ".short 0xF198, 0xB832", // IRQ
    ".short 0xF198, 0xB830", // FIQ

    ".section .text.start, \"ax\"",
    ".align 2",
    ".thumb",
    ".thumb_func",
    ".global _start",
    "_start:",
    // Switch to SVC mode with IRQ/FIQ masked.
    "mrs r0, cpsr",
    "bic r0, r0, #0x1f",
    "orr r0, r0, #0xd3",
    "msr cpsr_cf, r0",
    // Set stack pointer to top of 800 KiB TCM SRAM.
    "ldr sp, =0x00260000",
    // Zero .bss.
    "ldr r0, =_sbss",
    "ldr r1, =_ebss",
    "movs r2, #0",
    "1:",
    "cmp r0, r1",
    "bcs 2f",
    "str r2, [r0], #4",
    "b 1b",
    "2:",
    "bl rust_main",
    "3:",
    "wfi",
    "b 3b",
);

#[inline]
fn mmio_read32(addr: u32) -> u32 {
    unsafe { ptr::read_volatile(addr as *const u32) }
}

fn enable_cycle_counter() {
    // PMCR: E (bit 0) | C (bit 2, reset cycle counter)
    // PMCNTENSET: C (bit 31)
    unsafe {
        asm!(
            "mcr p15, 0, {pmcr}, c9, c12, 0",
            "mcr p15, 0, {en},   c9, c12, 1",
            pmcr = in(reg) 0x5u32,
            en = in(reg) (1u32 << 31),
            options(nomem, nostack, preserves_flags),
        );
    }
}

fn read_pmccntr() -> u32 {
    let val: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c9, c13, 0", v = out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

fn read_cp15_u32<const CRN: u8, const CRM: u8, const OP2: u8>() -> u32 {
    let val: u32;
    unsafe {
        // Only the fixed IDs used below are instantiated.
        match (CRN, CRM, OP2) {
            (0, 0, 0) => asm!("mrc p15, 0, {v}, c0, c0, 0", v = out(reg) val, options(nomem, nostack, preserves_flags)),
            (1, 0, 0) => asm!("mrc p15, 0, {v}, c1, c0, 0", v = out(reg) val, options(nomem, nostack, preserves_flags)),
            (0, 0, 4) => asm!("mrc p15, 0, {v}, c0, c0, 4", v = out(reg) val, options(nomem, nostack, preserves_flags)),
            _ => val = 0,
        }
    }
    val
}

fn read_cpsr() -> u32 {
    let val: u32;
    unsafe {
        asm!("mrs {v}, cpsr", v = out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

fn telemetry_ptr() -> *mut Telemetry {
    TELEMETRY_ADDR as *mut Telemetry
}

fn append_log(tel: &mut Telemetry, msg: &[u8]) {
    let mut len = tel.log_len.get() as usize;
    for &b in msg {
        if len >= LOG_CAP {
            break;
        }
        tel.log[len] = b;
        len += 1;
    }
    tel.log_len.set(len as u32);
}

fn read_erom_word(addr: u32) -> u32 {
    mmio_read32(addr)
}

fn scan_erom(erom_ptr: u32, out: &mut [CoreInfo; MAX_CORES]) -> usize {
    let mut p = erom_ptr;
    let mut count = 0usize;

    for _ in 0..256 {
        let w = read_erom_word(p);
        let desc = LocalRegisterCopy::<u32, DmpDesc::Register>::new(w);
        match desc.read_as_enum(DmpDesc::KIND) {
            Some(DmpDesc::KIND::Value::Eot) => break,
            Some(DmpDesc::KIND::Value::Component) => {}
            _ => {
                p = p.wrapping_add(4);
                continue;
            }
        }

        let comp_a = LocalRegisterCopy::<u32, DmpCompA::Register>::new(w);
        let comp_b = LocalRegisterCopy::<u32, DmpCompB::Register>::new(read_erom_word(p.wrapping_add(4)));
        p = p.wrapping_add(8);

        let designer = comp_a.read(DmpCompA::DESIGNER);
        let id = comp_a.read(DmpCompA::PARTNUM);
        let rev = comp_b.read(DmpCompB::REVISION);
        let num_sport = comp_b.read(DmpCompB::NUM_SPORT);
        let num_mport = comp_b.read(DmpCompB::NUM_MPORT);
        let num_swrap = comp_b.read(DmpCompB::NUM_SWRAP);
        let num_mwrap = comp_b.read(DmpCompB::NUM_MWRAP);

        if num_sport == 0 && num_mport == 0 && num_swrap == 0 && num_mwrap == 0 {
            continue;
        }

        let mut base = 0u32;
        let mut wrapbase = 0u32;

        // Collect first slave base (port 0) and first slave/master wrapper address.
        for _ in 0..32 {
            let aw = read_erom_word(p);
            let ad = LocalRegisterCopy::<u32, DmpDesc::Register>::new(aw);
            match ad.read_as_enum(DmpDesc::KIND) {
                Some(DmpDesc::KIND::Value::Eot) | Some(DmpDesc::KIND::Value::Component) => break,
                Some(DmpDesc::KIND::Value::Address) => {
                    p = p.wrapping_add(4);
                    let af = LocalRegisterCopy::<u32, DmpAddr::Register>::new(aw);
                    let stype = af.read_as_enum(DmpAddr::SLAVE_TYPE);
                    let abase = af.read(DmpAddr::ADDR_BASE) << 12;
                    let port = af.read(DmpAddr::PORT_NUM);
                    if af.read_as_enum(DmpAddr::SIZE_TYPE) == Some(DmpAddr::SIZE_TYPE::Value::SzDesc) {
                        let sw = read_erom_word(p);
                        p = p.wrapping_add(4);
                        if (sw & 1) != 0 {
                            p = p.wrapping_add(4);
                        }
                    }
                    match stype {
                        Some(DmpAddr::SLAVE_TYPE::Value::Slave) if port == 0 && base == 0 => {
                            base = abase;
                        }
                        Some(DmpAddr::SLAVE_TYPE::Value::SWrap)
                        | Some(DmpAddr::SLAVE_TYPE::Value::MWrap)
                            if wrapbase == 0 =>
                        {
                            wrapbase = abase;
                        }
                        _ => {}
                    }
                }
                _ => {
                    p = p.wrapping_add(4);
                }
            }
        }

        if count < MAX_CORES {
            out[count] = CoreInfo {
                designer: U32::new(designer),
                id: U32::new(id),
                rev: U32::new(rev),
                base: U32::new(base),
                wrapbase: U32::new(wrapbase),
            };
            count += 1;
        }
    }

    count
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    // Zero telemetry region before populating.
    unsafe {
        ptr::write_bytes(telemetry_ptr(), 0, 1);
    }

    enable_cycle_counter();

    let cc_base = sdio::CHIPCOMMON_BASE;
    let chipid = mmio_read32(cc_base + chipcommon::CHIPID_OFFSET as u32);
    let caps = mmio_read32(cc_base + chipcommon::CAPABILITIES_OFFSET as u32);
    let erom = mmio_read32(cc_base + chipcommon::EROMPTR_OFFSET as u32);

    let mut cores = [CoreInfo::default(); MAX_CORES];
    let core_count = scan_erom(erom, &mut cores);

    let tel = unsafe { &mut *telemetry_ptr() };
    tel.magic = TELEMETRY_MAGIC;
    tel.version = U32::new(1);
    tel.state = U32::new(1);
    tel.heartbeat = U32::new(0);
    tel.exc_kind = U32::new(0);
    tel.cycles = U64::new(read_pmccntr() as u64);
    tel.chipid = U32::new(chipid);
    tel.capabilities = U32::new(caps);
    tel.erom_ptr = U32::new(erom);
    tel.midr = U32::new(read_cp15_u32::<0, 0, 0>());
    tel.sctlr = U32::new(read_cp15_u32::<1, 0, 0>());
    tel.mpuir = U32::new(read_cp15_u32::<0, 0, 4>());
    tel.cpsr = U32::new(read_cpsr());
    tel.core_count = U32::new(core_count as u32);
    tel.cores = cores;
    append_log(tel, b"cyw43455-rs bare-metal boot OK (no ROM, no HNDRTE)\n");

    let _ = STACK_TOP;

    let mut beat = 0u32;
    let mut hi = 0u32;
    let mut last = read_pmccntr();
    loop {
        let now = read_pmccntr();
        if now < last {
            hi = hi.wrapping_add(1);
        }
        last = now;
        beat = beat.wrapping_add(1);

        unsafe {
            ptr::write_volatile(&raw mut (*telemetry_ptr()).heartbeat, U32::new(beat));
            ptr::write_volatile(
                &raw mut (*telemetry_ptr()).cycles,
                U64::new(((hi as u64) << 32) | (now as u64)),
            );
        }

        for _ in 0..1000 {
            core::hint::spin_loop();
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        ptr::write_volatile(&raw mut (*telemetry_ptr()).state, U32::new(0xDEAD));
    }
    loop {
        core::hint::spin_loop();
    }
}
