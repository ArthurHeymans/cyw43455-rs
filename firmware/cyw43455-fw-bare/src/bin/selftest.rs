//! Bring-up checks for `tools/dump_rom/cyw_load.c`: SDIO echo, D11, PHY, receive and transmit.

#![no_std]
#![no_main]

use aarch32_cpu::register::{Midr, Mpuir};
use cyw43455_fw::telemetry::{CoreInfo, LOG_CAP, MAX_CORES, TELEMETRY_MAGIC, Telemetry};
use cyw43455_fw_bare::boot::{self, read_pmccntr};
use cyw43455_fw_bare::mmio::{self, shared_read, shared_write};
use cyw43455_fw_bare::{d11, erom, exception, halt_always, phy, sdio, tx_check};
use cyw43455_regs::chipcommon;
use tock_registers::Read;
use zerocopy::little_endian::{U32, U64};

fn append_log(tel_ptr: *mut Telemetry, msg: &[u8]) {
    let mut len = unsafe { shared_read(&raw const (*tel_ptr).log_len) }.get() as usize;
    for &b in msg {
        if len >= LOG_CAP {
            break;
        }
        unsafe { shared_write(&raw mut (*tel_ptr).log[len], b) };
        len += 1;
    }
    unsafe { shared_write(&raw mut (*tel_ptr).log_len, U32::new(len as u32)) };
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_main() -> ! {
    let tel_ptr = exception::telemetry_ptr();
    let sctlr = boot::init();

    let chipid = mmio::CHIPCOMMON.reg(chipcommon::CHIPID).get();
    let caps = mmio::CHIPCOMMON.reg(chipcommon::CAPABILITIES).get();
    let erom_ptr = mmio::CHIPCOMMON.reg(chipcommon::EROMPTR).get();

    let mut cores = [CoreInfo::default(); MAX_CORES];
    let core_count = erom::scan_erom(erom_ptr, &mut cores);

    unsafe {
        shared_write(&raw mut (*tel_ptr).magic, TELEMETRY_MAGIC);
        shared_write(&raw mut (*tel_ptr).version, U32::new(3));
        shared_write(
            &raw mut (*tel_ptr).state,
            U32::new(exception::STATE_RUNNING),
        );
        shared_write(&raw mut (*tel_ptr).chipid, U32::new(chipid));
        shared_write(&raw mut (*tel_ptr).capabilities, U32::new(caps));
        shared_write(&raw mut (*tel_ptr).erom_ptr, U32::new(erom_ptr));
        shared_write(&raw mut (*tel_ptr).midr, U32::new(Midr::read().raw_value()));
        shared_write(&raw mut (*tel_ptr).sctlr, U32::new(sctlr));
        shared_write(
            &raw mut (*tel_ptr).mpuir,
            U32::new(Mpuir::read().raw_value()),
        );
        shared_write(&raw mut (*tel_ptr).cpsr, U32::new(exception::read_cpsr()));
        shared_write(&raw mut (*tel_ptr).core_count, U32::new(core_count as u32));
        shared_write(&raw mut (*tel_ptr).cores, cores);
    }
    append_log(tel_ptr, b"cyw43455-rs M2.1: MPU+DMA64\n");

    let mut echo = match unsafe { sdio::F2Echo::init() } {
        Ok(e) => e,
        Err(_) => halt_always!(0xD001),
    };
    append_log(tel_ptr, b"DMA64 ready, F2_READY set\n");

    // Milestone 3: bring up D11 MAC core, test SHM/AMT, and boot staged ucode if present.
    let mut d11_running = unsafe { d11::bring_up_and_report() }.ok().flatten();
    append_log(tel_ptr, b"D11 bring-up done\n");

    // Milestone 4a/4c: probe AC-PHY + Radio 20691, then capture live 802.11 RX frames on ch 6/1/11.
    if let Some(mut core) = d11_running.take() {
        let probe_ok = phy::probe_and_report(&mut core).is_ok();
        append_log(tel_ptr, b"PHY probe done\n");
        if probe_ok && let Ok((core, rx, ap)) = phy::capture_rx_and_report(core) {
            append_log(tel_ptr, b"D11 RX capture done\n");
            tx_check::run_and_report(core, rx, ap);
            append_log(tel_ptr, b"D11 TX check done\n");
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
                shared_write(&raw mut (*tel_ptr).heartbeat, U32::new(beat));
                shared_write(
                    &raw mut (*tel_ptr).cycles,
                    U64::new(((hi as u64) << 32) | (now as u64)),
                );
                shared_write(&raw mut (*tel_ptr).sdio_corestatus, U32::new(cs));
                shared_write(&raw mut (*tel_ptr).sdio_intstatus, U32::new(is));
                shared_write(&raw mut (*tel_ptr).sdio_rx_frames, U32::new(echo.rx_frames));
                shared_write(&raw mut (*tel_ptr).sdio_tx_frames, U32::new(echo.tx_frames));
                shared_write(&raw mut (*tel_ptr).sdio_rx_errors, U32::new(echo.rx_errors));
                shared_write(&raw mut (*tel_ptr).sdio_last_len, U32::new(echo.last_len));
                shared_write(&raw mut (*tel_ptr).sdio_last_seq, U32::new(echo.last_seq));
                shared_write(&raw mut (*tel_ptr).dma_rx_status0, U32::new(rs0));
                shared_write(&raw mut (*tel_ptr).dma_rx_status1, U32::new(rs1));
                shared_write(&raw mut (*tel_ptr).dma_tx_status0, U32::new(ts0));
                shared_write(&raw mut (*tel_ptr).dma_tx_status1, U32::new(ts1));
                shared_write(&raw mut (*tel_ptr).dma_err_count, U32::new(echo.dma_errors));
                shared_write(
                    &raw mut (*tel_ptr).sdio_rx_dropped,
                    U32::new(echo.rx_dropped),
                );
            }
        }
    }
}
