# cyw43455-rs

Reverse-engineering tools and `no_std` Rust firmware groundwork for the CYW43455 / BCM43455C0 Wi-Fi chip on Raspberry Pi 5.

## Layout

- `crates/cyw43455-fw` — `no_std` parser for firmware images, 12-byte flash-patch tables, mask ROM overlays, and raw 64-bit D11 microcode (`zerocopy`).
- `crates/cyw43455-regs` — `no_std` SDIO backplane, ARMCR4, and D11 MAC register/bitfield definitions (`tock-registers`).
- `crates/cyw43455-tool` — host CLI (`inspect`, `extract`) for pulling `ucode.bin`, `templateram.bin`, `rom_patched.bin`, and merged `complete.bin`.
- `firmware/cyw43455-fw-stub` — `thumbv7r-none-eabi` `#![no_std]` stub linked at `0x22D000` (`LENGTH = 0x4000`, past the firmware tail `0x22CC1D` and reclaim section `[0x21F060, 0x22CAD4)`).
- `firmware/cyw43455-fw-bare` — standalone `#![no_std]` bare-metal Cortex-R4 Rust firmware at `0x198000` with stock MPU setup, its own exception vectors and trampolines at `0x199C00`, SDIO F2 DMA64 SDPCM echo, D11 MAC and AC-PHY bring-up, and 802.11 receive and transmit on 2.4 GHz channel 1 (`cyw43455-rs-bare.bin`). It starts from a powered-off chip. The only Broadcom code it runs is the D11 microcode. It also uses register init values and PHY tables taken from the stock firmware.
- `tools/dump_rom` — Linux SDIO F1/F2 standalone kernel modules (GPL-2.0): `dump_rom.c` dumps mask ROM and live TCM RAM; `cyw_load.c` uploads `cyw43455-rs-bare.bin` and runs the F2 DMA64 stress & fault-trampoline verification suite (`test_mode=0|1`). With `load_ucode=1` it also checks beacon reception and that an access point acknowledges and answers our frames.
- `tools/ghidra` — headless Ghidra setup script (`SetupCyw43455.java`) for `ARM:LE:32:v7` analysis.
- `dumps/` — local gitignored firmware/ROM dumps (never committed).

## Verified target (Raspberry Pi 5 Model B Rev 1.1)

- Chip: `BCM4345/6 (cyw)`, F1 signature `0x15264345`, `corerev 54`, `phytype 11`, `phyrev 20`, `radiorev 0.88.3.11`
- Firmware: `7.45.265 (28bca26 CY)`, `Ucode Ver: 1043.2170`, `FWID 01-b677b91b` (609,309 bytes)
- Memory map: `ROM 0x000000..+0xB0000`, `RAM 0x198000..+0xC8000`, `FP 0x199000..0x199BF4` (255 entries), `UCODE 0x21F24C..+0xCFA8`, `TEMPLATERAM 0x22C1F4..+0x8E0`, `boot-patch reclaim 0x21F060..0x22CAD4`, `patch_base 0x22D000..0x231000` (bump `0x2029EC` `heap_start` literal to `0x231000`)

## Commands

```sh
cargo test
cargo run -p cyw43455-tool -- inspect dumps/cyfmac43455-sdio-standard.bin --rom dumps/rom.bin
cargo run -p cyw43455-tool -- extract dumps/cyfmac43455-sdio-standard.bin --rom dumps/rom.bin --out out
cargo build --release --manifest-path firmware/cyw43455-fw-stub/Cargo.toml --target thumbv7r-none-eabi
```
