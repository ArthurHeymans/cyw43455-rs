use std::path::PathBuf;

use cyw43455_fw::{BCM43455C0_7_45_265, FirmwareImage, MaskRom};

fn dump_path(name: &str) -> Option<PathBuf> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../dumps")
        .join(name);
    path.exists().then_some(path)
}

#[test]
fn parses_real_pi5_firmware_and_matches_extracted_ucode() {
    let Some(fw_path) = dump_path("cyfmac43455-sdio-standard.bin") else {
        return;
    };
    let Some(ucode_path) = dump_path("ucode.bin") else {
        return;
    };
    let Some(tmpl_path) = dump_path("templateram.bin") else {
        return;
    };

    let fw_bytes = std::fs::read(fw_path).unwrap();
    let fw = FirmwareImage::parse(&fw_bytes, &BCM43455C0_7_45_265).unwrap();

    assert_eq!(fw.flash_patches().unwrap().len(), 255);
    assert!(
        fw.version_banner()
            .unwrap()
            .contains("Version: 7.45.265 (28bca26 CY)")
    );
    assert_eq!(fw.dvid(), Some("DVID 01-16dd0023"));

    let ucode = fw.ucode().unwrap();
    let expected_ucode = std::fs::read(ucode_path).unwrap();
    assert_eq!(ucode.as_bytes(), expected_ucode.as_slice());
    assert_eq!(ucode.insns().unwrap().len(), 6645);

    let expected_tmpl = std::fs::read(tmpl_path).unwrap();
    assert_eq!(fw.template_ram().unwrap(), expected_tmpl.as_slice());
}

#[test]
fn applies_all_flash_patches_to_real_mask_rom() {
    let Some(fw_path) = dump_path("cyfmac43455-sdio-standard.bin") else {
        return;
    };
    let Some(rom_path) = dump_path("rom.bin") else {
        return;
    };

    let fw_bytes = std::fs::read(fw_path).unwrap();
    let rom_bytes = std::fs::read(rom_path).unwrap();

    let fw = FirmwareImage::parse(&fw_bytes, &BCM43455C0_7_45_265).unwrap();
    let rom = MaskRom::parse(&rom_bytes, &BCM43455C0_7_45_265).unwrap();

    let mut patched = vec![0u8; rom.as_bytes().len()];
    let count = rom.write_patched(&fw, &mut patched).unwrap();
    assert_eq!(count, 255);
    assert_ne!(patched, rom_bytes);
}
