mod elf;

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use cyw43455_fw::d11_report::UCODE_STAGE_ADDR;
use cyw43455_fw::{BCM43455C0_7_45_265, FirmwareImage, MemoryMap, RamAddr};

const TARGET: &str = "thumbv7r-none-eabi";
const FIRMWARE_BIN: &str = "cyw43455-fw-bare";
const DEFAULT_FIRMWARE_NAME: &str = "cyw43455-fw-bare.bin";
const DEFAULT_IMAGE_NAME: &str = "brcmfmac43455-sdio.bin";

const USAGE: &str = "usage: cargo xtask <command>
  firmware [output-file]                build flat cyw43455-fw-bare.bin
  image <stock-fw.bin> [output-file]    build brcmfmac43455-sdio.bin";

enum Action {
    Firmware {
        out: Option<PathBuf>,
    },
    Image {
        stock: PathBuf,
        out: Option<PathBuf>,
    },
}

fn build_flat_firmware(root: &Path, target_dir: &Path, map: &MemoryMap) -> Result<Vec<u8>, String> {
    let stage_limit = map
        .ram_offset(RamAddr(UCODE_STAGE_ADDR))
        .ok_or_else(|| "stage address outside RAM".to_string())?;
    let fw_dir = root.join("firmware/cyw43455-fw-bare");
    let status = Command::new(env!("CARGO"))
        .args([
            "build",
            "--release",
            "--bin",
            FIRMWARE_BIN,
            "--target",
            TARGET,
            "--target-dir",
        ])
        .arg(target_dir)
        .current_dir(&fw_dir)
        .status()
        .map_err(|e| format!("failed to run cargo: {e}"))?;
    if !status.success() {
        return Err(format!("cargo build failed for {FIRMWARE_BIN}"));
    }
    let elf_path = target_dir.join(TARGET).join("release").join(FIRMWARE_BIN);
    let elf_bytes = fs::read(&elf_path).map_err(|e| format!("read {}: {e}", elf_path.display()))?;
    elf::flatten_arm_elf32(&elf_bytes, map.ram_start.0, stage_limit)
}

fn write_output(out_path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    fs::write(out_path, bytes).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    println!("{}", out_path.display());
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let action = match args.as_slice() {
        [cmd] if cmd == "firmware" => Action::Firmware { out: None },
        [cmd, out] if cmd == "firmware" => Action::Firmware {
            out: Some(PathBuf::from(out)),
        },
        [cmd, stock] if cmd == "image" => Action::Image {
            stock: PathBuf::from(stock),
            out: None,
        },
        [cmd, stock, out] if cmd == "image" => Action::Image {
            stock: PathBuf::from(stock),
            out: Some(PathBuf::from(out)),
        },
        _ => return Err(USAGE.to_string()),
    };

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "missing workspace root".to_string())?;
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let target_dir = match env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => cwd.join(dir),
        None => root.join("target"),
    };
    let map = &BCM43455C0_7_45_265;
    let program = build_flat_firmware(root, &target_dir, map)?;

    match action {
        Action::Firmware { out } => {
            let out_path =
                out.unwrap_or_else(|| target_dir.join("images").join(DEFAULT_FIRMWARE_NAME));
            write_output(&out_path, &program)
        }
        Action::Image { stock, out } => {
            let stock_bytes =
                fs::read(&stock).map_err(|e| format!("read {}: {e}", stock.display()))?;
            let stock_fw = FirmwareImage::parse(&stock_bytes, map)
                .map_err(|e| format!("parse stock fw: {e:?}"))?;
            let staged = stock_fw
                .stage(&program)
                .map_err(|e| format!("stage image: {e:?}"))?;
            let mut image = vec![0u8; staged.len()];
            staged
                .write_into(&mut image)
                .map_err(|e| format!("write staged image: {e:?}"))?;
            let out_path =
                out.unwrap_or_else(|| target_dir.join("images").join(DEFAULT_IMAGE_NAME));
            write_output(&out_path, &image)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
