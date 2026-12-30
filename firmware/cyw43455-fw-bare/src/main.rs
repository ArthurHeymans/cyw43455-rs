#![no_std]
#![no_main]

mod d11;
mod d11_queue;
mod dma64;
mod erom;
mod exception;
mod mmio;
mod mpu;
mod phy;
mod phy_setup;
mod phy_tables;
mod pmu;
mod report;
mod sdio;
mod tx_check;

use core::arch::{asm, global_asm};
use core::ptr;
use cyw43455_fw::telemetry::{CoreInfo, LOG_CAP, MAX_CORES, TELEMETRY_MAGIC, Telemetry};
use cyw43455_regs::chipcommon;
use zerocopy::little_endian::{U32, U64};

global_asm!(
    // Exception vectors. The CPU takes them from address 0, so each branch is encoded for
    // that address, not for where the image is linked. The SDIO loader writes the first word
    // there to start us, and `_start` copies the rest. They are zero after power-on.
    ".section .vectors, \"ax\"",
    ".align 2",
    ".thumb",
    ".global _vectors",
    "_vectors:",
    "b.w . + 0x00198080",        // Reset -> _start
    "b.w . + 0x00199C00 - 0x04", // Undefined instruction
    "b.w . + 0x00199C1C - 0x08", // Supervisor call
    "b.w . + 0x00199C38 - 0x0C", // Prefetch abort
    "b.w . + 0x00199C5A - 0x10", // Data abort
    "b.w . + 0x00199C7C - 0x14", // Reserved
    "b.w . + 0x00199C9E - 0x18", // IRQ
    "b.w . + 0x00199CC0 - 0x1C", // FIQ
    ".section .text.start, \"ax\"",
    ".align 2",
    ".thumb",
    ".thumb_func",
    ".global _start",
    "_start:",
    // SVC mode, IRQ/FIQ masked.
    "mrs r0, cpsr",
    "bic r0, r0, #0x1f",
    "orr r0, r0, #0xd3",
    "msr cpsr_cf, r0",
    // Install the exception vectors.
    "ldr r0, =_vectors",
    "movs r1, #0",
    "ldmia r0, {{r2-r9}}",
    "stmia r1, {{r2-r9}}",
    "dsb",
    "isb",
    // Main stack sits well below telemetry (0x0025F000) and exception stack (0x0025EF00).
    "ldr sp, =0x0025E000",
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

fn enable_cycle_counter() {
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

pub(crate) fn read_pmccntr() -> u32 {
    let val: u32;
    unsafe {
        asm!("mrc p15, 0, {v}, c9, c13, 0", v = out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

fn read_cp15_id(op2: u8) -> u32 {
    let val: u32;
    unsafe {
        match op2 {
            0 => {
                asm!("mrc p15, 0, {v}, c0, c0, 0", v = out(reg) val, options(nomem, nostack, preserves_flags))
            }
            4 => {
                asm!("mrc p15, 0, {v}, c0, c0, 4", v = out(reg) val, options(nomem, nostack, preserves_flags))
            }
            _ => {
                asm!("mrc p15, 0, {v}, c1, c0, 0", v = out(reg) val, options(nomem, nostack, preserves_flags))
            }
        }
    }
    val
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

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    let tel_ptr = exception::telemetry_ptr();
    unsafe {
        ptr::write_bytes(tel_ptr, 0, 1);
    }

    // Enable stock MPU map first so 0x1800_0000.. is Shareable Device before any MMIO access.
    let sctlr = mpu::init();
    enable_cycle_counter();
    if pmu::init().is_err() {
        halt_always!(0xC10C);
    }

    let chipid = mmio::CHIPCOMMON.read32(0x1800_0000 + chipcommon::CHIPID_OFFSET);
    let caps = mmio::CHIPCOMMON.read32(0x1800_0000 + chipcommon::CAPABILITIES_OFFSET);
    let erom_ptr = mmio::CHIPCOMMON.read32(0x1800_0000 + chipcommon::EROMPTR_OFFSET);

    let mut cores = [CoreInfo::default(); MAX_CORES];
    let core_count = erom::scan_erom(erom_ptr, &mut cores);

    let tel = unsafe { &mut *tel_ptr };
    tel.magic = TELEMETRY_MAGIC;
    tel.version = U32::new(3);
    tel.state = U32::new(exception::STATE_RUNNING);
    tel.chipid = U32::new(chipid);
    tel.capabilities = U32::new(caps);
    tel.erom_ptr = U32::new(erom_ptr);
    tel.midr = U32::new(read_cp15_id(0));
    tel.sctlr = U32::new(sctlr);
    tel.mpuir = U32::new(read_cp15_id(4));
    tel.cpsr = U32::new(exception::read_cpsr());
    tel.core_count = U32::new(core_count as u32);
    tel.cores = cores;
    append_log(tel, b"cyw43455-rs M2.1: MPU+DMA64\n");

    let mut echo = match unsafe { sdio::F2Echo::init() } {
        Ok(e) => e,
        Err(_) => halt_always!(0xD001),
    };
    append_log(unsafe { &mut *tel_ptr }, b"DMA64 ready, F2_READY set\n");

    // Milestone 3: bring up D11 MAC core, test SHM/AMT, and boot staged ucode if present.
    let mut d11_running = unsafe { d11::bring_up_and_report() }.ok().flatten();
    append_log(unsafe { &mut *tel_ptr }, b"D11 bring-up done\n");

    // Milestone 4a/4c: probe AC-PHY + Radio 20691, then capture live 802.11 RX frames on ch 6/1/11.
    if let Some(mut core) = d11_running.take() {
        let probe_ok = phy::probe_and_report(&mut core).is_ok();
        append_log(unsafe { &mut *tel_ptr }, b"PHY probe done\n");
        if probe_ok && let Ok((core, rx, ap)) = phy::capture_rx_and_report(core) {
            append_log(unsafe { &mut *tel_ptr }, b"D11 RX capture done\n");
            tx_check::run_and_report(core, rx, ap);
            append_log(unsafe { &mut *tel_ptr }, b"D11 TX check done\n");
        }
    }

    let mut beat = 0u32;
    let mut hi = 0u32;
    let mut last = read_pmccntr();
    let mut last_pub_state = (0u32, 0u32, 0u32, 0u32);

    loop {
        echo.poll();

        let now = read_pmccntr();
        if now < last {
            hi = hi.wrapping_add(1);
        }
        last = now;
        beat = beat.wrapping_add(1);

        let cur_state = (
            echo.tx_frames,
            echo.rx_errors,
            echo.rx_dropped,
            echo.dma_errors,
        );
        if (beat & 0x3F) == 0 || cur_state != last_pub_state {
            last_pub_state = cur_state;
            let (cs, is, rs0, rs1, ts0, ts1) = echo.regs();
            unsafe {
                ptr::write_volatile(&raw mut (*tel_ptr).heartbeat, U32::new(beat));
                ptr::write_volatile(
                    &raw mut (*tel_ptr).cycles,
                    U64::new(((hi as u64) << 32) | (now as u64)),
                );
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_corestatus, U32::new(cs));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_intstatus, U32::new(is));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_rx_frames, U32::new(echo.rx_frames));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_tx_frames, U32::new(echo.tx_frames));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_rx_errors, U32::new(echo.rx_errors));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_last_len, U32::new(echo.last_len));
                ptr::write_volatile(&raw mut (*tel_ptr).sdio_last_seq, U32::new(echo.last_seq));
                ptr::write_volatile(&raw mut (*tel_ptr).dma_rx_status0, U32::new(rs0));
                ptr::write_volatile(&raw mut (*tel_ptr).dma_rx_status1, U32::new(rs1));
                ptr::write_volatile(&raw mut (*tel_ptr).dma_tx_status0, U32::new(ts0));
                ptr::write_volatile(&raw mut (*tel_ptr).dma_tx_status1, U32::new(ts1));
                ptr::write_volatile(&raw mut (*tel_ptr).dma_err_count, U32::new(echo.dma_errors));
                ptr::write_volatile(
                    &raw mut (*tel_ptr).sdio_rx_dropped,
                    U32::new(echo.rx_dropped),
                );
            }
        }
    }
}
