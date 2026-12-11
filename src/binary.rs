//! Bounded recognition of executable-image headers, not validation by an OS loader.
use std::io::{self, Read};

pub const MAX_UNIVERSAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PE_OFFSET: u64 = 1024 * 1024;
const MAX_MACH_COMMAND_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub struct BinaryInfo {
    pub format: &'static str,
    pub architectures: Vec<&'static str>,
}

pub fn inspect<R: Read>(mut reader: R) -> Result<BinaryInfo, String> {
    let magic = read::<4>(&mut reader, "binary magic")?;
    let (format, arch) = match magic {
        [0x7f, b'E', b'L', b'F'] => ("elf", elf(reader)?),
        [b'M', b'Z', _, _] => ("pe", pe(reader)?),
        [0xcf, 0xfa, 0xed, 0xfe] => ("mach-o", mach(reader)?),
        [0xca, 0xfe, 0xba, width @ (0xbe | 0xbf)] => {
            return universal(reader, width == 0xbf);
        }
        _ => return Err("unsupported binary magic".into()),
    };
    Ok(BinaryInfo {
        format,
        architectures: vec![arch],
    })
}

fn read<const N: usize>(reader: &mut impl Read, part: &str) -> Result<[u8; N], String> {
    let mut buf = [0; N];
    reader
        .read_exact(&mut buf)
        .map_err(|err| format!("cannot read {part}: {err}"))?;
    Ok(buf)
}

fn skip(reader: &mut impl Read, bytes: u64, part: &str) -> Result<(), String> {
    let consumed = io::copy(&mut reader.take(bytes), &mut io::sink())
        .map_err(|err| format!("cannot read {part}: {err}"))?;
    if consumed != bytes {
        return Err(format!("truncated {part}"));
    }
    Ok(())
}

fn elf(mut reader: impl Read) -> Result<&'static str, String> {
    // The four magic octets have already been consumed.
    let ident = read::<12>(&mut reader, "ELF identification")?;
    if ident[..3] != [2, 1, 1] {
        return Err("ELF must be 64-bit, little-endian, version 1".into());
    }
    let hdr = read::<48>(&mut reader, "ELF64 header")?;
    if !matches!(le16(&hdr, 0), 2 | 3) || le32(&hdr, 4) != 1 || le16(&hdr, 36) != 64 {
        return Err("invalid or unsupported ELF64 image header".into());
    }
    let arch = match le16(&hdr, 2) {
        62 => "x86_64",
        183 => "aarch64",
        _ => return Err("unsupported ELF machine".into()),
    };
    Ok(arch)
}

fn pe(mut reader: impl Read) -> Result<&'static str, String> {
    let dos_tail = read::<60>(&mut reader, "PE DOS header")?;
    let offset = u64::from(le32(&dos_tail, 56));
    if !(64..=MAX_PE_OFFSET).contains(&offset) {
        return Err("PE header offset outside the 64-byte to 1 MiB inspection limit".into());
    }
    skip(&mut reader, offset - 64, "PE header gap")?;
    let hdr = read::<24>(&mut reader, "PE signature and COFF header")?;
    if &hdr[..4] != b"PE\0\0" {
        return Err("invalid PE signature".into());
    }
    let arch = match le16(&hdr, 4) {
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        _ => return Err("unsupported PE machine".into()),
    };
    let sections = u64::from(le16(&hdr, 6));
    let opt_size = u64::from(le16(&hdr, 20));
    let flags = le16(&hdr, 22);
    if opt_size < 112 || !(1..=96).contains(&sections) || flags & 0x0002 == 0 {
        return Err("invalid PE image header size, section count, or flags".into());
    }
    let opt = read::<112>(&mut reader, "PE32+ optional header")?;
    if le16(&opt, 0) != 0x20b || u64::from(le32(&opt, 108)) > (opt_size - 112) / 8 {
        return Err("invalid PE32+ optional header or directory count".into());
    }
    skip(&mut reader, opt_size - 112, "PE optional-header tail")?;
    skip(&mut reader, sections * 40, "PE section table")?;
    Ok(arch)
}

#[derive(Clone, Copy)]
struct Slice {
    cpu: u32,
    subtype: u32,
    start: u64,
    end: u64,
}

fn universal(mut reader: impl Read, fat64: bool) -> Result<BinaryInfo, String> {
    // Apple's file format is big endian. Keep the exact supported slice set
    // small and check the real inner header rather than trusting the table.
    let count = u32::from_be_bytes(read(&mut reader, "universal Mach-O slice count")?);
    if count != 2 {
        return Err("universal Mach-O must have exactly two slices".into());
    }
    let mut position = 8 + if fat64 { 64 } else { 40 };
    let mut pair = [
        universal_slice(&mut reader, fat64)?,
        universal_slice(&mut reader, fat64)?,
    ];
    pair.sort_unstable_by_key(|slice| slice.start);
    if pair[0].cpu == pair[1].cpu {
        return Err("duplicate CPU in universal Mach-O".into());
    }
    if pair[0].start < position || pair[0].end > pair[1].start {
        return Err("universal Mach-O slices overlap the table or each other".into());
    }
    for slice in pair {
        skip(
            &mut reader,
            slice.start - position,
            "universal Mach-O slice gap",
        )?;
        let size = slice.end - slice.start;
        let mut inner = (&mut reader).take(size);
        if read::<4>(&mut inner, "universal Mach-O inner magic")? != [0xcf, 0xfa, 0xed, 0xfe] {
            return Err("universal Mach-O slice is not a thin 64-bit Mach-O".into());
        }
        mach_header(&mut inner, Some((slice.cpu, slice.subtype)))?;
        // Require that the declared ranges exist, even on streaming archive
        // members. The advertised size alone is not evidence of readable bytes.
        let remainder = inner.limit();
        skip(&mut inner, remainder, "universal Mach-O slice payload")?;
        position = slice.end;
    }
    Ok(BinaryInfo {
        format: "mach-o",
        architectures: vec!["x86_64", "aarch64"],
    })
}

fn universal_slice(reader: &mut impl Read, fat64: bool) -> Result<Slice, String> {
    let cpu = u32::from_be_bytes(read(reader, "universal Mach-O CPU type")?);
    let subtype = u32::from_be_bytes(read(reader, "universal Mach-O CPU subtype")?);
    if !matches!(cpu, 0x0100_0007 | 0x0100_000c) {
        return Err("unsupported universal Mach-O CPU type".into());
    }
    let (start, size) = if fat64 {
        (
            u64::from_be_bytes(read(reader, "universal Mach-O offset")?),
            u64::from_be_bytes(read(reader, "universal Mach-O size")?),
        )
    } else {
        (
            u64::from(u32::from_be_bytes(read(reader, "universal Mach-O offset")?)),
            u64::from(u32::from_be_bytes(read(reader, "universal Mach-O size")?)),
        )
    };
    let align = u32::from_be_bytes(read(reader, "universal Mach-O alignment")?);
    if fat64 && read::<4>(reader, "universal Mach-O reserved field")? != [0; 4] {
        return Err("universal Mach-O reserved field must be zero".into());
    }
    if align > 24 || start % (1 << align) != 0 {
        return Err("invalid universal Mach-O slice alignment".into());
    }
    let end = start
        .checked_add(size)
        .filter(|end| *end <= MAX_UNIVERSAL_BYTES && size >= 32)
        .ok_or("universal Mach-O slice range invalid or beyond 32 MiB inspection limit")?;
    Ok(Slice {
        cpu,
        subtype,
        start,
        end,
    })
}

fn mach(mut reader: impl Read) -> Result<&'static str, String> {
    mach_header(&mut reader, None)
}

fn mach_header(
    mut reader: impl Read,
    expected: Option<(u32, u32)>,
) -> Result<&'static str, String> {
    let hdr = read::<28>(&mut reader, "Mach-O 64-bit header")?;
    let cpu = le32(&hdr, 0);
    if expected.is_some_and(|pair| pair != (cpu, le32(&hdr, 4))) {
        return Err("universal Mach-O slice CPU metadata disagrees with its inner header".into());
    }
    let arch = match cpu {
        0x0100_0007 => "x86_64",
        0x0100_000c => "aarch64",
        _ => return Err("unsupported Mach-O CPU type".into()),
    };
    if !matches!(le32(&hdr, 8), 2 | 6 | 8) {
        return Err("unsupported Mach-O file type (expected executable, dylib, or bundle)".into());
    }
    let commands = u64::from(le32(&hdr, 12));
    let mut remaining = u64::from(le32(&hdr, 16));
    if remaining > MAX_MACH_COMMAND_BYTES || commands == 0 || commands > remaining / 8 {
        return Err("Mach-O command table exceeds limits or is invalid".into());
    }
    for _ in 0..commands {
        let command = read::<8>(&mut reader, "Mach-O load command")?;
        let size = u64::from(le32(&command, 4));
        if le32(&command, 0) == 0 || size < 8 || size % 8 != 0 || size > remaining {
            return Err("invalid Mach-O load command".into());
        }
        skip(&mut reader, size - 8, "Mach-O load-command body")?;
        remaining -= size;
    }
    if remaining != 0 {
        return Err("Mach-O load-command lengths do not match the header".into());
    }
    Ok(arch)
}

fn le16(bytes: &[u8], start: usize) -> u16 {
    u16::from_le_bytes([bytes[start], bytes[start + 1]])
}

fn le32(bytes: &[u8], start: usize) -> u32 {
    u32::from_le_bytes([
        bytes[start],
        bytes[start + 1],
        bytes[start + 2],
        bytes[start + 3],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_elf(machine: u16) -> [u8; 64] {
        let mut b = [0; 64];
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        b[16] = 3; // ET_DYN / PIE
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20] = 1;
        b[52] = 64;
        b
    }

    fn fixture_pe(machine: u16) -> [u8; 240] {
        let mut b = [0; 240];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 64; // e_lfanew
        b[64..68].copy_from_slice(b"PE\0\0");
        b[68..70].copy_from_slice(&machine.to_le_bytes());
        b[70] = 1;
        b[84] = 112;
        b[86] = 2; // executable image characteristic
        b[88..90].copy_from_slice(&0x020b_u16.to_le_bytes());
        b
    }

    fn fixture_mach(cpu: u32) -> [u8; 40] {
        let mut b = [0; 40];
        b[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        b[4..8].copy_from_slice(&cpu.to_le_bytes());
        b[12] = 2;
        b[16] = 1;
        b[20] = 8;
        b[32] = 1; // only the size/alignment, not this command payload, is audited
        b[36] = 8;
        b
    }

    fn fixture_universal(fat64: bool) -> Vec<u8> {
        let mut b = vec![0; 296];
        b[..4].copy_from_slice(&[0xca, 0xfe, 0xba, if fat64 { 0xbf } else { 0xbe }]);
        b[7] = 2;
        let stride = if fat64 { 32 } else { 20 };
        // Table order deliberately differs from on-disk slice order.
        for (index, cpu, offset) in [(0, 0x0100_000c_u32, 256), (1, 0x0100_0007, 128)] {
            let start = 8 + index * stride;
            b[start..start + 4].copy_from_slice(&cpu.to_be_bytes());
            let off = if fat64 { 8 } else { 4 };
            b[start + 8 + off - 2..start + 8 + off].copy_from_slice(&(offset as u16).to_be_bytes());
            b[start + 8 + off * 2 - 1] = 40;
            b[start + 8 + off * 2 + 3] = 7;
            b[offset..offset + 40].copy_from_slice(&fixture_mach(cpu));
        }
        b
    }

    #[test]
    fn universal_checks_both_widths_and_all_prefixes() {
        for fat64 in [false, true] {
            let bytes = fixture_universal(fat64);
            let info = inspect(&bytes[..]).unwrap();
            assert_eq!(info.format, "mach-o");
            assert_eq!(info.architectures, ["x86_64", "aarch64"]);
            for n in 0..bytes.len() {
                assert!(inspect(&bytes[..n]).is_err(), "accepted prefix {n}");
            }
        }
    }

    #[test]
    fn universal_rejects_wrong_duplicate_overlap_and_unbounded_slices() {
        let valid = fixture_universal(false);
        let mut wrong = valid.clone();
        wrong[256..296].copy_from_slice(&fixture_mach(0x0100_0007));
        assert!(inspect(&wrong[..]).unwrap_err().contains("disagrees"));
        let mut duplicate = valid.clone();
        duplicate[8..12].copy_from_slice(&0x0100_0007_u32.to_be_bytes());
        assert!(inspect(&duplicate[..]).unwrap_err().contains("duplicate"));
        let mut overlap = valid.clone();
        overlap[40..44].copy_from_slice(&200_u32.to_be_bytes());
        assert!(inspect(&overlap[..]).unwrap_err().contains("overlap"));
        let mut huge = valid;
        huge[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(inspect(&huge[..]).unwrap_err().contains("alignment"));
        let mut huge = fixture_universal(true);
        huge[16..24].copy_from_slice(&((1_u64 << 63) - 128).to_be_bytes());
        huge[24..32].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(inspect(&huge[..]).unwrap_err().contains("range"));
        assert!(inspect(&b"\xca\xfe\xba\xbe\0\0\0\x41"[..]).is_err());
    }

    #[test]
    fn recognizes_all_six_supported_format_arch_pairs() {
        let expected = [
            (fixture_elf(62).to_vec(), "elf", "x86_64"),
            (fixture_elf(183).to_vec(), "elf", "aarch64"),
            (fixture_pe(0x8664).to_vec(), "pe", "x86_64"),
            (fixture_pe(0xaa64).to_vec(), "pe", "aarch64"),
            (fixture_mach(0x0100_0007).to_vec(), "mach-o", "x86_64"),
            (fixture_mach(0x0100_000c).to_vec(), "mach-o", "aarch64"),
        ];
        for (bytes, format, arch) in expected {
            let found = inspect(&bytes[..]).unwrap();
            assert_eq!(
                found,
                BinaryInfo {
                    format,
                    architectures: vec![arch],
                }
            );
        }
    }

    #[test]
    fn rejects_every_truncated_prefix_of_fixtures() {
        for bytes in [
            fixture_elf(62).to_vec(),
            fixture_pe(0x8664).to_vec(),
            fixture_mach(0x0100_0007).to_vec(),
        ] {
            for n in 0..bytes.len() {
                assert!(inspect(&bytes[..n]).is_err(), "prefix {n} was accepted");
            }
        }
    }

    #[test]
    fn rejects_unsupported_or_inconsistent_headers() {
        let mut elf = fixture_elf(62);
        elf[5] = 2; // not an ELF little-endian x86_64 header
        assert!(inspect(&elf[..]).is_err());

        let mut pe = fixture_pe(0x8664);
        pe[88] = 0x0b;
        pe[89] = 0x01; // PE32 instead of PE32+
        assert!(inspect(&pe[..]).is_err());

        let mut mach = fixture_mach(0x0100_000c);
        mach[36] = 5; // undersized, unaligned load command
        assert!(inspect(&mach[..]).is_err());
    }

    #[test]
    fn pe_refuses_unbounded_header_gap_without_reading_it() {
        let mut bytes = fixture_pe(0xaa64);
        bytes[60..64].copy_from_slice(&(MAX_PE_OFFSET as u32 + 1).to_le_bytes());
        let mut reader = io::Cursor::new(bytes);
        assert!(inspect(&mut reader).is_err());
        assert_eq!(reader.position(), 64);
    }
}
