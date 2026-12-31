#![no_std]

pub mod aggregation;
pub mod bcdc;
pub mod control;
pub mod d11_report;
pub mod dot11;
pub mod event;
pub mod keys;
pub mod pll;
pub mod power;
pub mod power_save;
pub mod predistortion;
pub mod rate;
pub mod reorder;
pub mod scan;
pub mod sdpcm;
pub mod spectrum;
pub mod station;
pub mod symbols;
pub mod telemetry;
pub mod tx;

use core::fmt;
use d11_report::{UCODE_STAGE_ADDR, UCODE_STAGE_MAGIC, UCODE_STAGE_MAX_BYTES, UcodeStageHeader};
use zerocopy::little_endian::{U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct RomAddr(pub u32);

impl fmt::Debug for RomAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RomAddr(0x{:06x})", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct RamAddr(pub u32);

impl fmt::Debug for RamAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RamAddr(0x{:06x})", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryMap {
    pub name: &'static str,
    pub ram_start: RamAddr,
    pub ram_size: u32,
    pub rom_start: RomAddr,
    pub rom_size: u32,
    pub fp_data_base: RamAddr,
    pub fp_config_base: RamAddr,
    pub fp_config_end: RamAddr,
    pub ucode_start: RamAddr,
    pub ucode_size: u32,
    pub template_ram_start: RamAddr,
    pub template_ram_size: u32,
    /// D11 register init table (`InitVal` records, without the end marker).
    pub initvals_start: RamAddr,
    pub initvals_size: u32,
    pub hndrte_reclaim_0_start: RamAddr,
    pub hndrte_reclaim_0_end: RamAddr,
    /// Conflict-free region placed past the stock firmware tail (requires
    /// bumping `symbols::HEAP_START_LITERAL` to `patch_start + patch_size`).
    pub patch_base: RamAddr,
    pub patch_size: u32,
}

impl MemoryMap {
    pub const fn patch_start(&self) -> RamAddr {
        self.patch_base
    }

    pub const fn heap_start_after_patch(&self) -> RamAddr {
        RamAddr(self.patch_base.0 + self.patch_size)
    }

    pub const fn ram_offset(&self, addr: RamAddr) -> Option<usize> {
        if addr.0 >= self.ram_start.0 {
            let off = addr.0 - self.ram_start.0;
            if off <= self.ram_size {
                return Some(off as usize);
            }
        }
        None
    }

    pub const fn rom_offset(&self, addr: RomAddr) -> Option<usize> {
        if addr.0 >= self.rom_start.0 {
            let off = addr.0 - self.rom_start.0;
            if off <= self.rom_size {
                return Some(off as usize);
            }
        }
        None
    }
}

/// Memory map for CYW43455 / BCM43455C0 firmware 7.45.265 (28bca26 CY),
/// as shipped on Raspberry Pi OS Trixie for Raspberry Pi 5.
pub const BCM43455C0_7_45_265: MemoryMap = MemoryMap {
    name: "BCM43455C0 7.45.265 (28bca26 CY)",
    ram_start: RamAddr(0x198000),
    ram_size: 0x0C8000,
    rom_start: RomAddr(0x000000),
    rom_size: 0x0B0000,
    fp_data_base: RamAddr(0x198800),
    fp_config_base: RamAddr(0x199000),
    fp_config_end: RamAddr(0x199BF4),
    ucode_start: RamAddr(0x21F24C),
    ucode_size: 0x00CFA8,
    template_ram_start: RamAddr(0x22C1F4),
    template_ram_size: 0x0008E0,
    initvals_start: RamAddr(0x1F3D8C),
    initvals_size: 0x0014F8,
    hndrte_reclaim_0_start: RamAddr(0x21F060),
    hndrte_reclaim_0_end: RamAddr(0x22CAD4),
    patch_base: RamAddr(0x22D000),
    patch_size: 0x004000,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OutOfBounds,
    InvalidAlignment,
    ImageTooLarge { actual: usize, max: usize },
    RomSizeMismatch { actual: usize, expected: usize },
    InvalidFlashPatch { index: usize },
}

/// Hardware flash-patch descriptor redirecting a ROM address to RAM data.
#[derive(Clone, Copy, Debug, FromBytes, Immutable, KnownLayout)]
#[repr(C)]
pub struct FlashPatchEntry {
    rom_addr: U32,
    len: U32,
    ram_data_ptr: U32,
}

impl FlashPatchEntry {
    pub fn rom_addr(self) -> RomAddr {
        RomAddr(self.rom_addr.get())
    }

    pub fn len(self) -> u32 {
        self.len.get()
    }

    pub fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub fn ram_data_ptr(self) -> RamAddr {
        RamAddr(self.ram_data_ptr.get())
    }
}

/// Raw 64-bit little-endian D11 microcode instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, Immutable, KnownLayout)]
#[repr(transparent)]
pub struct UcodeInsn(pub U64);

impl UcodeInsn {
    pub fn bits(self) -> u64 {
        self.0.get()
    }
}

pub struct Ucode<'a> {
    data: &'a [u8],
}

impl<'a> Ucode<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if !data.len().is_multiple_of(core::mem::size_of::<UcodeInsn>()) {
            return Err(Error::InvalidAlignment);
        }
        Ok(Self { data })
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    pub fn insns(&self) -> Result<&'a [UcodeInsn], Error> {
        <[UcodeInsn]>::ref_from_bytes(self.data).map_err(|_| Error::InvalidAlignment)
    }
}

pub struct FirmwareImage<'a> {
    data: &'a [u8],
    map: &'a MemoryMap,
}

impl<'a> FirmwareImage<'a> {
    pub fn parse(data: &'a [u8], map: &'a MemoryMap) -> Result<Self, Error> {
        if data.len() > map.ram_size as usize {
            return Err(Error::ImageTooLarge {
                actual: data.len(),
                max: map.ram_size as usize,
            });
        }
        let img = Self { data, map };
        img.range(map.ram_start, 0x20)?;
        img.range(map.fp_config_base, fp_table_len(map)?)?;
        img.range(map.ucode_start, map.ucode_size as usize)?;
        img.range(map.template_ram_start, map.template_ram_size as usize)?;
        Ok(img)
    }

    pub fn map(&self) -> &'a MemoryMap {
        self.map
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    pub fn range(&self, addr: RamAddr, len: usize) -> Result<&'a [u8], Error> {
        let start = self.map.ram_offset(addr).ok_or(Error::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(Error::OutOfBounds)?;
        self.data.get(start..end).ok_or(Error::OutOfBounds)
    }

    /// Cortex-R4 exception vector bytes at RAM base (`0x00..0x20`).
    pub fn vectors(&self) -> &'a [u8] {
        &self.data[..0x20]
    }

    pub fn flash_patches(&self) -> Result<&'a [FlashPatchEntry], Error> {
        let len = fp_table_len(self.map)?;
        let bytes = self.range(self.map.fp_config_base, len)?;
        <[FlashPatchEntry]>::ref_from_bytes(bytes).map_err(|_| Error::InvalidAlignment)
    }

    pub fn ucode(&self) -> Result<Ucode<'a>, Error> {
        let bytes = self.range(self.map.ucode_start, self.map.ucode_size as usize)?;
        Ucode::parse(bytes)
    }

    pub fn template_ram(&self) -> Result<&'a [u8], Error> {
        self.range(
            self.map.template_ram_start,
            self.map.template_ram_size as usize,
        )
    }

    pub fn initvals(&self) -> Result<&'a [u8], Error> {
        self.range(self.map.initvals_start, self.map.initvals_size as usize)
    }

    /// Validates `program` and the stock microcode parts and returns a
    /// `StagedImage` ready to write into a caller-owned buffer.
    pub fn stage(&self, program: &'a [u8]) -> Result<StagedImage<'a>, Error> {
        let stage = self
            .map
            .ram_offset(RamAddr(UCODE_STAGE_ADDR))
            .ok_or(Error::OutOfBounds)?;
        if program.len() > stage {
            return Err(Error::ImageTooLarge {
                actual: program.len(),
                max: stage,
            });
        }
        let parts = [
            self.ucode()?.as_bytes(),
            self.template_ram()?,
            self.initvals()?,
        ];
        let payload_len = parts
            .iter()
            .try_fold(core::mem::size_of::<UcodeStageHeader>(), |acc, part| {
                acc.checked_add(part.len())
            })
            .ok_or(Error::OutOfBounds)?;
        if payload_len > UCODE_STAGE_MAX_BYTES {
            return Err(Error::ImageTooLarge {
                actual: payload_len,
                max: UCODE_STAGE_MAX_BYTES,
            });
        }
        let total = stage.checked_add(payload_len).ok_or(Error::OutOfBounds)?;
        if total > self.map.ram_size as usize {
            return Err(Error::ImageTooLarge {
                actual: total,
                max: self.map.ram_size as usize,
            });
        }
        let [ucode_len, tpl_len, initvals_len] = [
            u32::try_from(parts[0].len()).map_err(|_| Error::OutOfBounds)?,
            u32::try_from(parts[1].len()).map_err(|_| Error::OutOfBounds)?,
            u32::try_from(parts[2].len()).map_err(|_| Error::OutOfBounds)?,
        ]
        .map(U32::new);
        let header = UcodeStageHeader {
            magic: UCODE_STAGE_MAGIC,
            ucode_len,
            tpl_len,
            initvals_len,
        };
        Ok(StagedImage {
            program,
            stage,
            header,
            parts,
            total,
        })
    }

    /// Extracts the trailing firmware identification string if present.
    pub fn version_banner(&self) -> Option<&'a str> {
        let marker = b"43455c0-roml/";
        let tail = self.data.get(self.data.len().saturating_sub(512)..)?;
        let start = tail.windows(marker.len()).position(|w| w == marker)?;
        let rest = &tail[start..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        core::str::from_utf8(&rest[..end]).ok()
    }

    /// Extracts the trailing `DVID ...` string if present.
    pub fn dvid(&self) -> Option<&'a str> {
        let marker = b"DVID ";
        let tail = self.data.get(self.data.len().saturating_sub(64)..)?;
        let start = tail.windows(marker.len()).position(|w| w == marker)?;
        let rest = &tail[start..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        core::str::from_utf8(&rest[..end]).ok()
    }
}

pub struct StagedImage<'a> {
    program: &'a [u8],
    stage: usize,
    header: UcodeStageHeader,
    parts: [&'a [u8]; 3],
    total: usize,
}

impl StagedImage<'_> {
    pub fn len(&self) -> usize {
        self.total
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn write_into(&self, out: &mut [u8]) -> Result<usize, Error> {
        if out.len() < self.total {
            return Err(Error::OutOfBounds);
        }
        out[..self.program.len()].copy_from_slice(self.program);
        out[self.program.len()..self.stage].fill(0);
        let mut cursor = self.stage;
        for chunk in core::iter::once(self.header.as_bytes()).chain(self.parts) {
            out[cursor..cursor + chunk.len()].copy_from_slice(chunk);
            cursor += chunk.len();
        }
        Ok(self.total)
    }
}

pub struct MaskRom<'a> {
    data: &'a [u8],
    map: &'a MemoryMap,
}

impl<'a> MaskRom<'a> {
    pub fn parse(data: &'a [u8], map: &'a MemoryMap) -> Result<Self, Error> {
        let expected = map.rom_size as usize;
        if data.len() != expected {
            return Err(Error::RomSizeMismatch {
                actual: data.len(),
                expected,
            });
        }
        Ok(Self { data, map })
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.data
    }

    pub fn range(&self, addr: RomAddr, len: usize) -> Result<&'a [u8], Error> {
        let start = self.map.rom_offset(addr).ok_or(Error::OutOfBounds)?;
        let end = start.checked_add(len).ok_or(Error::OutOfBounds)?;
        self.data.get(start..end).ok_or(Error::OutOfBounds)
    }

    /// Copies the ROM into `out` and overlays every flash patch from `fw`.
    pub fn write_patched(&self, fw: &FirmwareImage<'_>, out: &mut [u8]) -> Result<usize, Error> {
        if out.len() != self.data.len() {
            return Err(Error::RomSizeMismatch {
                actual: out.len(),
                expected: self.data.len(),
            });
        }
        out.copy_from_slice(self.data);

        let patches = fw.flash_patches()?;
        let mut applied = 0usize;
        for (index, entry) in patches.iter().enumerate() {
            let len = entry.len() as usize;
            if len == 0 {
                continue;
            }
            let src = fw
                .range(entry.ram_data_ptr(), len)
                .map_err(|_| Error::InvalidFlashPatch { index })?;
            let dst_start = self
                .map
                .rom_offset(entry.rom_addr())
                .ok_or(Error::InvalidFlashPatch { index })?;
            let dst_end = dst_start
                .checked_add(len)
                .ok_or(Error::InvalidFlashPatch { index })?;
            let dst = out
                .get_mut(dst_start..dst_end)
                .ok_or(Error::InvalidFlashPatch { index })?;
            dst.copy_from_slice(src);
            applied += 1;
        }
        Ok(applied)
    }
}

fn fp_table_len(map: &MemoryMap) -> Result<usize, Error> {
    map.fp_config_end
        .0
        .checked_sub(map.fp_config_base.0)
        .map(|v| v as usize)
        .ok_or(Error::OutOfBounds)
}
