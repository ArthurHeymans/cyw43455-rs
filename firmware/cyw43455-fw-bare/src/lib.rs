//! Bare-metal firmware for the CYW43455, shared by the `cyw43455-fw-bare` firmware that
//! `brcmfmac` loads and the `selftest` program that `tools/dump_rom/cyw_load.c` loads.

#![no_std]

pub mod boot;
pub mod console;
pub mod copy;
pub mod d11;
pub mod d11_queue;
pub mod dma64;
pub mod erom;
pub mod exception;
pub mod halt;
pub mod host;
pub mod mac;
pub mod mmio;
pub mod mpu;
pub mod phy;
pub mod phy_setup;
pub mod phy_setup_5g;
pub mod phy_setup_width;
pub mod phy_tables;
pub mod pmu;
pub mod predistortion;
pub mod radio;
pub mod reorder;
pub mod report;
pub mod sdio;
pub mod tx_check;
