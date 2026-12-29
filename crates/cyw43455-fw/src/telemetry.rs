//! Shared `#![no_std]` telemetry layout exchanged over SRAM between the
//! bare-metal Cortex-R4 firmware and host loaders.

use zerocopy::little_endian::{U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const TELEMETRY_ADDR: u32 = 0x0025_F000;
pub const TELEMETRY_MAGIC: [u8; 8] = *b"CYW43RS1";
pub const MAX_CORES: usize = 16;
pub const LOG_CAP: usize = 256;

#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct CoreInfo {
    pub designer: U32,
    pub id: U32,
    pub rev: U32,
    pub base: U32,
    pub wrapbase: U32,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct Telemetry {
    pub magic: [u8; 8],
    pub version: U32,
    pub state: U32,
    pub heartbeat: U32,
    pub exc_kind: U32,
    pub cycles: U64,
    pub chipid: U32,
    pub capabilities: U32,
    pub erom_ptr: U32,
    pub midr: U32,
    pub sctlr: U32,
    pub mpuir: U32,
    pub cpsr: U32,
    pub core_count: U32,
    pub cores: [CoreInfo; MAX_CORES],
    pub exc_pc: U32,
    pub exc_lr: U32,
    pub exc_dfsr: U32,
    pub exc_dfar: U32,
    pub exc_ifsr: U32,
    pub exc_ifar: U32,
    pub sdio_corestatus: U32,
    pub sdio_intstatus: U32,
    pub sdio_rx_frames: U32,
    pub sdio_tx_frames: U32,
    pub sdio_rx_errors: U32,
    pub sdio_last_len: U32,
    pub sdio_last_seq: U32,
    pub dma_tx_status0: U32,
    pub dma_rx_status0: U32,
    pub dma_tx_status1: U32,
    pub dma_rx_status1: U32,
    pub log_len: U32,
    pub log: [u8; LOG_CAP],
    pub exc_spsr: U32,
    pub dma_err_count: U32,
    pub sdio_rx_dropped: U32,
}
