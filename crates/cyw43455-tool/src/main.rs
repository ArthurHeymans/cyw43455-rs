use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use clap::{Parser, Subcommand};
use cyw43455_fw::{BCM43455C0_7_45_265, FirmwareImage, MaskRom, MemoryMap};

#[derive(Parser)]
#[command(name = "cyw43455-tool")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Inspect {
        fw: PathBuf,
        #[arg(long)]
        rom: Option<PathBuf>,
    },
    Extract {
        fw: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        rom: Option<PathBuf>,
    },
    /// Builds the image `brcmfmac` loads.
    Image {
        fw: PathBuf,
        #[arg(long)]
        program: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).with_context(|| format!("write {}", path.display()))
}

fn run(cmd: Command, map: &MemoryMap) -> Result<()> {
    match cmd {
        Command::Inspect { fw, rom } => {
            let fw_bytes = read_file(&fw)?;
            let image =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| anyhow!("parse fw: {e:?}"))?;
            let fps = image
                .flash_patches()
                .map_err(|e| anyhow!("flash patches: {e:?}"))?;
            let ucode = image.ucode().map_err(|e| anyhow!("ucode: {e:?}"))?;
            let insns = ucode.insns().map_err(|e| anyhow!("ucode insns: {e:?}"))?;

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
                    .map_err(|e| anyhow!("template ram: {e:?}"))?
                    .len()
            );
            if let Some(banner) = image.version_banner() {
                println!("banner:        {banner}");
            }
            if let Some(dvid) = image.dvid() {
                println!("dvid:          {dvid}");
            }

            if let Some(rom_path) = rom {
                let rom_bytes = read_file(&rom_path)?;
                let mask_rom =
                    MaskRom::parse(&rom_bytes, map).map_err(|e| anyhow!("parse rom: {e:?}"))?;
                let mut patched = vec![0u8; rom_bytes.len()];
                let applied = mask_rom
                    .write_patched(&image, &mut patched)
                    .map_err(|e| anyhow!("patch rom: {e:?}"))?;
                println!(
                    "rom:           {:?}..+{:#x}, applied {applied} flash patches",
                    map.rom_start, map.rom_size
                );
            }
            Ok(())
        }
        Command::Image { fw, program, out } => {
            let fw_bytes = read_file(&fw)?;
            let stock =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| anyhow!("parse fw: {e:?}"))?;
            let prog = read_file(&program)?;
            let staged = stock
                .stage(&prog)
                .map_err(|e| anyhow!("stage image: {e:?}"))?;
            let mut image = vec![0u8; staged.len()];
            staged
                .write_into(&mut image)
                .map_err(|e| anyhow!("write staged image: {e:?}"))?;
            write_file(&out, &image)
        }
        Command::Extract { fw, out, rom } => {
            let fw_bytes = read_file(&fw)?;
            let image =
                FirmwareImage::parse(&fw_bytes, map).map_err(|e| anyhow!("parse fw: {e:?}"))?;
            fs::create_dir_all(&out).with_context(|| format!("mkdir {}", out.display()))?;

            write_file(
                &out.join("ucode.bin"),
                image.ucode().map_err(|e| anyhow!("{e:?}"))?.as_bytes(),
            )?;
            write_file(
                &out.join("templateram.bin"),
                image.template_ram().map_err(|e| anyhow!("{e:?}"))?,
            )?;

            if let Some(rom_path) = rom {
                let rom_bytes = read_file(&rom_path)?;
                let mask_rom =
                    MaskRom::parse(&rom_bytes, map).map_err(|e| anyhow!("parse rom: {e:?}"))?;
                let mut patched = vec![0u8; rom_bytes.len()];
                let applied = mask_rom
                    .write_patched(&image, &mut patched)
                    .map_err(|e| anyhow!("patch rom: {e:?}"))?;
                write_file(&out.join("rom_patched.bin"), &patched)?;

                let total = (map.ram_start.0 as usize)
                    .checked_add(fw_bytes.len())
                    .context("image size overflow")?;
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

fn main() -> Result<()> {
    run(Cli::parse().command, &BCM43455C0_7_45_265)
}
