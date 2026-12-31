use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cyw43455_fw::{BCM43455C0_7_45_265, FirmwareImage, MaskRom, MemoryMap};

enum Command {
    Inspect {
        fw: PathBuf,
        rom: Option<PathBuf>,
    },
    Extract {
        fw: PathBuf,
        out: PathBuf,
        rom: Option<PathBuf>,
    },
    /// Builds the image `brcmfmac` loads.
    Image {
        fw: PathBuf,
        program: PathBuf,
        out: PathBuf,
    },
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut it = args.into_iter().skip(1);
    let sub = it.next().ok_or_else(|| {
        "usage: cyw43455-tool <inspect|extract|image> <fw.bin> [--rom <rom.bin>] [--program <our.bin>] [--out <path>]"
            .to_string()
    })?;
    let fw = PathBuf::from(it.next().ok_or_else(|| "missing <fw.bin>".to_string())?);
    let mut rom = None;
    let mut out = None;
    let mut program = None;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--rom" => {
                rom = Some(PathBuf::from(
                    it.next()
                        .ok_or_else(|| "missing value for --rom".to_string())?,
                ));
            }
            "--out" => {
                out = Some(PathBuf::from(
                    it.next()
                        .ok_or_else(|| "missing value for --out".to_string())?,
                ));
            }
            "--program" => {
                program = Some(PathBuf::from(
                    it.next()
                        .ok_or_else(|| "missing value for --program".to_string())?,
                ));
            }
            other => return Err(format!("unexpected argument: {other}")),
        }
    }

    match sub.as_str() {
        "inspect" => {
            if out.is_some() {
                return Err("--out is only valid with extract".to_string());
            }
            Ok(Command::Inspect { fw, rom })
        }
        "extract" => Ok(Command::Extract {
            fw,
            out: out.ok_or_else(|| "extract requires --out <dir>".to_string())?,
            rom,
        }),
        "image" => Ok(Command::Image {
            fw,
            program: program.ok_or_else(|| "image requires --program <our.bin>".to_string())?,
            out: out.ok_or_else(|| "image requires --out <file>".to_string())?,
        }),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn run(cmd: Command, map: &MemoryMap) -> Result<(), String> {
    match cmd {
        Command::Inspect { fw, rom } => {
            let fw_bytes = fs::read(&fw).map_err(|e| format!("read {}: {e}", fw.display()))?;
            let image =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| format!("parse fw: {e:?}"))?;
            let fps = image
                .flash_patches()
                .map_err(|e| format!("flash patches: {e:?}"))?;
            let ucode = image.ucode().map_err(|e| format!("ucode: {e:?}"))?;
            let insns = ucode.insns().map_err(|e| format!("ucode insns: {e:?}"))?;

            println!("profile:       {}", map.name);
            println!(
                "ram range:     {:?}..+{:#x} ({} bytes loaded)",
                map.ram_start,
                map.ram_size,
                fw_bytes.len()
            );
            println!(
                "patch window:  {:?}..+{:#x}",
                map.patch_start(),
                map.patch_size
            );
            println!("flash patches: {} entries", fps.len());
            for (i, fp) in fps.iter().take(5).enumerate() {
                println!(
                    "  fp[{i:3}]: {:?} len={} <- {:?}",
                    fp.rom_addr(),
                    fp.len(),
                    fp.ram_data_ptr()
                );
            }
            println!(
                "ucode:         {:?}..+{:#x} ({} bytes, {} insns)",
                map.ucode_start,
                map.ucode_size,
                ucode.as_bytes().len(),
                insns.len()
            );
            println!(
                "template ram:  {:?}..+{:#x} ({} bytes)",
                map.template_ram_start,
                map.template_ram_size,
                image
                    .template_ram()
                    .map_err(|e| format!("template ram: {e:?}"))?
                    .len()
            );
            if let Some(banner) = image.version_banner() {
                println!("banner:        {banner}");
            }
            if let Some(dvid) = image.dvid() {
                println!("dvid:          {dvid}");
            }

            if let Some(rom_path) = rom {
                let rom_bytes =
                    fs::read(&rom_path).map_err(|e| format!("read {}: {e}", rom_path.display()))?;
                let mask_rom =
                    MaskRom::parse(&rom_bytes, map).map_err(|e| format!("parse rom: {e:?}"))?;
                let mut patched = vec![0u8; rom_bytes.len()];
                let applied = mask_rom
                    .write_patched(&image, &mut patched)
                    .map_err(|e| format!("patch rom: {e:?}"))?;
                println!(
                    "rom:           {:?}..+{:#x}, applied {applied} flash patches",
                    map.rom_start, map.rom_size
                );
            }
            Ok(())
        }
        Command::Image { fw, program, out } => {
            let read =
                |path: &Path| fs::read(path).map_err(|e| format!("read {}: {e}", path.display()));
            let fw_bytes = read(&fw)?;
            let stock =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| format!("parse fw: {e:?}"))?;
            let prog = read(&program)?;
            let staged = stock
                .stage(&prog)
                .map_err(|e| format!("stage image: {e:?}"))?;
            let mut image = vec![0u8; staged.len()];
            staged
                .write_into(&mut image)
                .map_err(|e| format!("write staged image: {e:?}"))?;
            write_file(&out, &image)
        }
        Command::Extract { fw, out, rom } => {
            let fw_bytes = fs::read(&fw).map_err(|e| format!("read {}: {e}", fw.display()))?;
            let image =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| format!("parse fw: {e:?}"))?;
            fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;

            write_file(
                &out.join("ucode.bin"),
                image.ucode().map_err(|e| format!("{e:?}"))?.as_bytes(),
            )?;
            write_file(
                &out.join("templateram.bin"),
                image.template_ram().map_err(|e| format!("{e:?}"))?,
            )?;

            if let Some(rom_path) = rom {
                let rom_bytes =
                    fs::read(&rom_path).map_err(|e| format!("read {}: {e}", rom_path.display()))?;
                let mask_rom =
                    MaskRom::parse(&rom_bytes, map).map_err(|e| format!("parse rom: {e:?}"))?;
                let mut patched = vec![0u8; rom_bytes.len()];
                let applied = mask_rom
                    .write_patched(&image, &mut patched)
                    .map_err(|e| format!("patch rom: {e:?}"))?;
                write_file(&out.join("rom_patched.bin"), &patched)?;

                let total = (map.ram_start.0 as usize)
                    .checked_add(fw_bytes.len())
                    .ok_or_else(|| "image size overflow".to_string())?;
                let mut complete = vec![0u8; total];
                let rom_start = map.rom_start.0 as usize;
                complete[rom_start..rom_start + patched.len()].copy_from_slice(&patched);
                let ram_start = map.ram_start.0 as usize;
                complete[ram_start..ram_start + fw_bytes.len()].copy_from_slice(&fw_bytes);
                write_file(&out.join("complete.bin"), &complete)?;
                println!(
                    "extracted ucode.bin, templateram.bin, rom_patched.bin ({applied} patches), complete.bin ({total} bytes)"
                );
            } else {
                println!("extracted ucode.bin, templateram.bin");
            }
            Ok(())
        }
    }
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))
}

fn main() -> ExitCode {
    let result = parse_args(env::args()).and_then(|cmd| run(cmd, &BCM43455C0_7_45_265));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
