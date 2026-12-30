//! Bring-up checks for `tools/dump_rom/cyw_load.c`: SDIO echo, D11, PHY, receive and transmit.

#![no_std]
#![no_main]

use core::arch::asm;
use core::ptr;
use cyw43455_fw::telemetry::{CoreInfo, LOG_CAP, MAX_CORES, TELEMETRY_MAGIC, Telemetry};
use cyw43455_fw_bare::boot::{self, read_pmccntr};
use cyw43455_fw_bare::{d11, erom, exception, halt_always, mmio, phy, sdio, tx_check};
use cyw43455_regs::chipcommon;
use zerocopy::little_endian::{U32, U64};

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
    let sctlr = boot::init();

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
