use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, KnownLayout};

const ELF_MAGIC: [u8; 4] = *b"\x7fELF";
const ELFCLASS32: u8 = 1;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_ARM: u16 = 40;
const PT_LOAD: u32 = 1;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u32 = 2;

#[derive(Clone, Copy, FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Elf32Ehdr {
    e_ident: [u8; 16],
    e_type: U16,
    e_machine: U16,
    e_version: U32,
    e_entry: U32,
    e_phoff: U32,
    e_shoff: U32,
    e_flags: U32,
    e_ehsize: U16,
    e_phentsize: U16,
    e_phnum: U16,
    e_shentsize: U16,
    e_shnum: U16,
    e_shstrndx: U16,
}

#[derive(Clone, Copy, FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Elf32Phdr {
    p_type: U32,
    p_offset: U32,
    p_vaddr: U32,
    p_paddr: U32,
    p_filesz: U32,
    p_memsz: U32,
    p_flags: U32,
    p_align: U32,
}

#[derive(Clone, Copy, FromBytes, Immutable, KnownLayout)]
#[repr(C)]
struct Elf32Shdr {
    sh_name: U32,
    sh_type: U32,
    sh_flags: U32,
    sh_addr: U32,
    sh_offset: U32,
    sh_size: U32,
    sh_link: U32,
    sh_info: U32,
    sh_addralign: U32,
    sh_entsize: U32,
}

struct LoadSegment {
    off: u32,
    end: u32,
    paddr: u32,
}

struct SectionChunk<'a> {
    dst: usize,
    data: &'a [u8],
}

fn read_table<'a, T: FromBytes + Immutable + KnownLayout>(
    elf: &'a [u8],
    offset: u32,
    entsize: u16,
    count: u16,
    label: &str,
) -> Result<&'a [T], String> {
    let entsize = usize::from(entsize);
    if entsize != size_of::<T>() {
        return Err(format!("unexpected {label} entry size: {entsize}"));
    }
    let off = usize::try_from(offset).map_err(|_| format!("{label} offset overflow"))?;
    let len = usize::from(count)
        .checked_mul(entsize)
        .ok_or_else(|| format!("{label} size overflow"))?;
    let end = off
        .checked_add(len)
        .ok_or_else(|| format!("{label} range overflow"))?;
    let bytes = elf
        .get(off..end)
        .ok_or_else(|| format!("{label} out of bounds"))?;
    <[T]>::ref_from_bytes(bytes).map_err(|_| format!("invalid {label}"))
}

/// Flattens allocated, file-backed sections of a little-endian ARM ELF32
/// executable into a flat binary covering `base_addr..base_addr + max_len`.
///
/// Requires a file-backed section at `base_addr` (the Cortex-R4 reset vector)
/// and rejects sections outside `max_len` before allocating.
pub fn flatten_arm_elf32(elf: &[u8], base_addr: u32, max_len: usize) -> Result<Vec<u8>, String> {
    let (ehdr, _) = Elf32Ehdr::ref_from_prefix(elf)
        .map_err(|_| "file too small for ELF32 header".to_string())?;

    if ehdr.e_ident[0..4] != ELF_MAGIC
        || ehdr.e_ident[4] != ELFCLASS32
        || ehdr.e_ident[5] != ELFDATA2LSB
        || ehdr.e_ident[6] != EV_CURRENT
        || ehdr.e_type.get() != ET_EXEC
        || ehdr.e_machine.get() != EM_ARM
        || ehdr.e_version.get() != u32::from(EV_CURRENT)
    {
        return Err("expected a little-endian ARM ELF32 executable".to_string());
    }

    let phdrs: &[Elf32Phdr] = read_table(
        elf,
        ehdr.e_phoff.get(),
        ehdr.e_phentsize.get(),
        ehdr.e_phnum.get(),
        "program header table",
    )?;
    let shdrs: &[Elf32Shdr] = read_table(
        elf,
        ehdr.e_shoff.get(),
        ehdr.e_shentsize.get(),
        ehdr.e_shnum.get(),
        "section header table",
    )?;

    let loads: Vec<LoadSegment> = phdrs
        .iter()
        .filter(|ph| ph.p_type.get() == PT_LOAD)
        .map(|ph| {
            let filesz = ph.p_filesz.get();
            let memsz = ph.p_memsz.get();
            if filesz > memsz {
                return Err("segment file size exceeds memory size".to_string());
            }
            let off = ph.p_offset.get();
            let end = off
                .checked_add(filesz)
                .ok_or_else(|| "segment file range overflow".to_string())?;
            Ok(LoadSegment {
                off,
                end,
                paddr: ph.p_paddr.get(),
            })
        })
        .collect::<Result<_, _>>()?;

    let mut chunks: Vec<SectionChunk<'_>> = Vec::new();
    for sh in shdrs {
        let size = sh.sh_size.get();
        if sh.sh_flags.get() & SHF_ALLOC == 0 || sh.sh_type.get() == SHT_NOBITS || size == 0 {
            continue;
        }
        let sh_off = sh.sh_offset.get();
        let sh_end = sh_off
            .checked_add(size)
            .ok_or_else(|| "section file range overflow".to_string())?;

        // Resolve the section's physical load address (LMA) from its enclosing
        // PT_LOAD segment so relocated sections (such as .data) land at LMA.
        let mut lma: Option<u32> = None;
        for seg in &loads {
            if sh_off >= seg.off && sh_end <= seg.end {
                let candidate = seg
                    .paddr
                    .checked_add(sh_off - seg.off)
                    .ok_or_else(|| "section LMA overflow".to_string())?;
                if let Some(prev) = lma
                    && prev != candidate
                {
                    return Err(format!(
                        "section at file offset {sh_off:#x} has conflicting PT_LOAD mappings ({prev:#x} vs {candidate:#x})"
                    ));
                }
                lma = Some(candidate);
            }
        }
        let lma = lma.ok_or_else(|| {
            format!("allocated section at file offset {sh_off:#x} has no PT_LOAD")
        })?;

        let img_off = lma
            .checked_sub(base_addr)
            .ok_or_else(|| format!("section at {lma:#x} is below base {base_addr:#x}"))?;
        let file_start = usize::try_from(sh_off).map_err(|_| "section offset overflow")?;
        let file_end = usize::try_from(sh_end).map_err(|_| "section end overflow")?;
        let data = elf
            .get(file_start..file_end)
            .ok_or_else(|| "section data out of bounds".to_string())?;
        let dst = usize::try_from(img_off).map_err(|_| "image offset overflow")?;
        chunks.push(SectionChunk { dst, data });
    }

    if chunks.is_empty() {
        return Err("ELF has no allocated file-backed sections".to_string());
    }

    chunks.sort_by_key(|chunk| chunk.dst);
    if chunks[0].dst != 0 {
        return Err(format!(
            "missing file-backed reset vector at base {base_addr:#x} (first section at +{:#x})",
            chunks[0].dst
        ));
    }

    let mut total_len = 0usize;
    for chunk in &chunks {
        if chunk.dst < total_len {
            return Err(format!("overlapping section at offset {:#x}", chunk.dst));
        }
        total_len = chunk
            .dst
            .checked_add(chunk.data.len())
            .ok_or_else(|| "flat binary size overflow".to_string())?;
        if total_len > max_len {
            return Err(format!(
                "program end +{total_len:#x} exceeds limit +{max_len:#x}"
            ));
        }
    }

    let mut flat = vec![0u8; total_len];
    for chunk in chunks {
        flat[chunk.dst..chunk.dst + chunk.data.len()].copy_from_slice(chunk.data);
    }
    Ok(flat)
}
