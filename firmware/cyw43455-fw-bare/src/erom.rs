//! PL-368 DMP EROM scanner.

use crate::mmio::EROM;
use cyw43455_fw::telemetry::{CoreInfo, MAX_CORES};
use cyw43455_regs::{DmpAddr, DmpCompA, DmpCompB, DmpDesc};
use tock_registers::LocalRegisterCopy;
use zerocopy::little_endian::U32;

pub fn scan_erom(erom_ptr: u32, out: &mut [CoreInfo; MAX_CORES]) -> usize {
    let read = |addr: u32| EROM.read32(addr.wrapping_sub(EROM.base() as u32));
    let mut p = erom_ptr;
    let mut count = 0usize;

    for _ in 0..256 {
        let w = read(p);
        let desc = LocalRegisterCopy::<u32, DmpDesc::Register>::new(w);
        match desc.read_as_enum(DmpDesc::KIND) {
            Some(DmpDesc::KIND::Value::Eot) => break,
            Some(DmpDesc::KIND::Value::Component) => {}
            _ => {
                p = p.wrapping_add(4);
                continue;
            }
        }

        let comp_a = LocalRegisterCopy::<u32, DmpCompA::Register>::new(w);
        let comp_b = LocalRegisterCopy::<u32, DmpCompB::Register>::new(read(p.wrapping_add(4)));
        p = p.wrapping_add(8);

        let designer = comp_a.read(DmpCompA::DESIGNER);
        let id = comp_a.read(DmpCompA::PARTNUM);
        let rev = comp_b.read(DmpCompB::REVISION);
        let num_sport = comp_b.read(DmpCompB::NUM_SPORT);
        let num_mport = comp_b.read(DmpCompB::NUM_MPORT);
        let num_swrap = comp_b.read(DmpCompB::NUM_SWRAP);
        let num_mwrap = comp_b.read(DmpCompB::NUM_MWRAP);

        if num_sport == 0 && num_mport == 0 && num_swrap == 0 && num_mwrap == 0 {
            continue;
        }

        let mut base = 0u32;
        let mut wrapbase = 0u32;

        for _ in 0..32 {
            let aw = read(p);
            let ad = LocalRegisterCopy::<u32, DmpDesc::Register>::new(aw);
            match ad.read_as_enum(DmpDesc::KIND) {
                Some(DmpDesc::KIND::Value::Eot) | Some(DmpDesc::KIND::Value::Component) => break,
                Some(DmpDesc::KIND::Value::Address) | Some(DmpDesc::KIND::Value::AddressExt) => {
                    let af = LocalRegisterCopy::<u32, DmpAddr::Register>::new(aw);
                    p = p.wrapping_add(4);
                    // 64-bit base address descriptor (kind 0xD) carries a high 32-bit word.
                    if af.is_set(DmpAddr::EXT) {
                        p = p.wrapping_add(4);
                    }
                    let stype = af.read_as_enum(DmpAddr::SLAVE_TYPE);
                    let abase = af.read(DmpAddr::ADDR_BASE) << 12;
                    let port = af.read(DmpAddr::PORT_NUM);
                    if af.read_as_enum(DmpAddr::SIZE_TYPE)
                        == Some(DmpAddr::SIZE_TYPE::Value::SzDesc)
                    {
                        let sw = read(p);
                        p = p.wrapping_add(4);
                        // Size descriptor bit 3 (0x8) indicates a 64-bit size extension word.
                        if LocalRegisterCopy::<u32, DmpAddr::Register>::new(sw).is_set(DmpAddr::EXT)
                        {
                            p = p.wrapping_add(4);
                        }
                    }
                    match stype {
                        Some(DmpAddr::SLAVE_TYPE::Value::Slave) if port == 0 && base == 0 => {
                            base = abase;
                        }
                        Some(DmpAddr::SLAVE_TYPE::Value::SWrap)
                        | Some(DmpAddr::SLAVE_TYPE::Value::MWrap)
                            if wrapbase == 0 =>
                        {
                            wrapbase = abase;
                        }
                        _ => {}
                    }
                }
                _ => {
                    p = p.wrapping_add(4);
                }
            }
        }

        if count < MAX_CORES {
            out[count] = CoreInfo {
                designer: U32::new(designer),
                id: U32::new(id),
                rev: U32::new(rev),
                base: U32::new(base),
                wrapbase: U32::new(wrapbase),
            };
            count += 1;
        }
    }

    count
}
