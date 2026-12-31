# cyw43455-rs

Firmware for the CYW43455 Wi-Fi chip on the Raspberry Pi 5, written in Rust.
The image combines this firmware with the D11 microcode from your own copy of
Broadcom's stock firmware.

```sh
(cd firmware/cyw43455-fw-bare && cargo build --release --target thumbv7r-none-eabi)
llvm-objcopy -O binary firmware/cyw43455-fw-bare/target/thumbv7r-none-eabi/release/cyw43455-fw-bare ours.bin
cargo run -p cyw43455-tool -- image dumps/cyfmac43455-sdio-standard.bin --program ours.bin --out brcmfmac43455-sdio.bin
```

Put `brcmfmac43455-sdio.bin` in a directory as `brcm/brcmfmac43455-sdio.bin`
next to the stock `.txt` and `.clm_blob` files, write that directory to
`/sys/module/firmware_class/parameters/path`, and reload `brcmfmac`.

`cargo test` runs the host tests.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. The kernel modules in
`tools/dump_rom` are GPL-2.0, and the driver patch in `tools/linux` is ISC.

Register init values and PHY tables come from Broadcom's stock firmware.
These licenses do not cover any rights Broadcom may have in them.
