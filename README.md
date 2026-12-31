# cyw43455-rs

Reverse-engineering tools and `no_std` Rust firmware groundwork for the CYW43455 / BCM43455C0 Wi-Fi chip on Raspberry Pi 5.

## Layout

- `crates/cyw43455-fw` — `no_std` parser for firmware images, 12-byte flash-patch tables, mask ROM overlays, and raw 64-bit D11 microcode (`zerocopy`).
- `crates/cyw43455-regs` — `no_std` SDIO backplane, ARMCR4, and D11 MAC register/bitfield definitions (`tock-registers`).
- `crates/cyw43455-tool` — host CLI (`inspect`, `extract`, `image`) for pulling `ucode.bin`, `templateram.bin`, `rom_patched.bin`, and merged `complete.bin`.
- `firmware/cyw43455-fw-stub` — `thumbv7r-none-eabi` `#![no_std]` stub linked at `0x22D000` (`LENGTH = 0x4000`, past the firmware tail `0x22CC1D` and reclaim section `[0x21F060, 0x22CAD4)`).
- `firmware/cyw43455-fw-bare` — standalone `#![no_std]` Cortex-R4 firmware at `0x198000`. It starts from a powered-off chip. The only Broadcom code it runs is the D11 microcode. It also uses register init values and PHY tables taken from the stock firmware.
  - `cyw43455-fw-bare`: the firmware the unmodified `brcmfmac` loads. It provides `wlan0`, scans the 2.4 and 5 GHz bands by listening, and joins networks: 802.11n at 20 MHz and 802.11ac at 80 MHz with one stream, WPA2 with AES in hardware, no power saving. It can also be a bridge, see below.
  - `selftest`: bring-up checks for `cyw_load.ko`: SDIO F2 DMA64 echo, D11 MAC and AC-PHY, beacon reception and on-air transmission on channel 1.
- `tools/dump_rom` — Linux SDIO F1/F2 standalone kernel modules (GPL-2.0): `dump_rom.c` dumps mask ROM and live TCM RAM; `cyw_load.c` uploads `selftest` as `cyw43455-rs-bare.bin` and runs the F2 DMA64 stress & fault-trampoline verification suite (`test_mode=0|1`). With `load_ucode=1` it also checks beacon reception and that an access point acknowledges and answers our frames.
- `tools/ghidra` — headless Ghidra setup script (`SetupCyw43455.java`) for `ARM:LE:32:v7` analysis.
- `tools/linux` — a patch for `brcmfmac` (ISC, like the driver) that offers the bridge mode to Linux.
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

## Running it under `brcmfmac`

The image combines our program with the microcode from your own copy of the stock firmware.

```sh
(cd firmware/cyw43455-fw-bare && cargo build --release --target thumbv7r-none-eabi)
llvm-objcopy -O binary firmware/cyw43455-fw-bare/target/thumbv7r-none-eabi/release/cyw43455-fw-bare ours.bin
cargo run -p cyw43455-tool -- image dumps/cyfmac43455-sdio-standard.bin --program ours.bin --out brcmfmac43455-sdio.bin
```

On the Pi, put it in a directory as `brcm/brcmfmac43455-sdio.bin` with the stock `.txt` and `.clm_blob`, write that directory to `/sys/module/firmware_class/parameters/path`, and reload `brcmfmac`. `modprobe brcmfmac debug=0x100000` shows the firmware's log.

## Speed

TCP over 2.4 GHz to an 802.11n access point in the same room, in Mbit/s, on the same evening:

| | receive | send | ping, 50% / 90% |
|---|---|---|---|
| this firmware | 43 | 46 | 3.0 / 5 ms |
| stock 7.45.265 | 44 | 57 | 3.0 / 4.5 ms |

The same over 5 GHz at 80 MHz, averages of alternating runs:

| | receive | send |
|---|---|---|
| this firmware | 174 | 275 |
| stock 7.45.265 | 157 | 270 |

The firmware does not know the rules of your country. It only sends to access points it hears, at 12.5 dBm at 5 GHz. It reports all channels to Linux as ones to listen on.

## Bridging

An access point only delivers frames for the address that joined it. As a bridge, `wlan0` sends and receives data frames with four addresses, so that others behind it can take part in the network. The access point must support that (`wds_sta=1` in `hostapd`, "WDS" in OpenWrt). `brcmfmac` needs the patch in `tools/linux`.

```sh
iw dev wlan0 set 4addr on
ip link set wlan0 master br0
wpa_supplicant -i wlan0 -b br0 -c wpa_supplicant.conf
```

Tested with OpenWrt (`hostapd`, `ath12k`): a device behind the bridge gets its own DHCP lease, others reach it under its own address, and TCP runs as fast as without the bridge. New keys every 15 seconds cost one ping each.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. The kernel modules in `tools/dump_rom` are GPL-2.0.

Register init values and PHY tables were taken from Broadcom's stock firmware; these licenses do not cover any rights Broadcom may have in them.
