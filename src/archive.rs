use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::MultiGzDecoder;
use zip::ZipArchive;
use zip::read::{ArchiveOffset, Config, ZipReadOptions};

use crate::binary::{self, BinaryInfo};

const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_TAR_EXPANDED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 8_192;
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 2 * 1024 * 1024;
// A PE header may begin at the 1 MiB limit and have a 64 KiB optional
// header plus a section table. Keep this envelope above the parser bounds.
const MAX_BINARY_PREFIX_BYTES: u64 = 1024 * 1024 + 72 * 1024;

type Inspection = Result<BinaryInfo, String>;

/// Classify a raw file or one exact member; never extract or execute file contents.
pub fn inspect_asset(path: &Path, member: Option<&str>) -> Inspection {
    if let Some(name) = member {
        validate_member(name)?;
    }
    let metadata = fs::metadata(path).map_err(|e| format!("cannot stat asset: {e}"))?;
    if !metadata.is_file() {
        return Err("asset must be a regular file".into());
    }
    let mut file = File::open(path).map_err(|e| format!("cannot open asset: {e}"))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("cannot stat opened asset: {e}"))?;
    if !metadata.is_file() {
        return Err("asset must be a regular file".into());
    }
    let Some(member) = member else {
        return binary::inspect(file.take(MAX_BINARY_PREFIX_BYTES));
    };
    let len = metadata.len();
    if len > MAX_ARCHIVE_BYTES {
        return Err("compressed archive exceeds 128 MiB budget".into());
    }

    let mut magic = [0_u8; 4];
    file.read_exact(&mut magic)
        .map_err(|e| format!("cannot read archive signature: {e}"))?;
    file.rewind()
        .map_err(|e| format!("cannot rewind archive: {e}"))?;
    match magic {
        [b'P', b'K', 3, 4] | [b'P', b'K', 5, 6] => inspect_zip(file, len, member),
        [0x1f, 0x8b, 8, _] => inspect_tar_gz(file.take(len), member),
        _ => Err("member selection requires an ordinary ZIP or gzip-compressed TAR".into()),
    }
}

fn validate_member(name: &str) -> Result<(), String> {
    if name.len() > 1024
        || name.contains(['\\', ':'])
        || name.chars().any(char::is_control)
        || name
            .split('/')
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err("member must be an exact, relative, forward-slash path".into());
    }
    Ok(())
}

/// Preflight the ordinary EOCD before the ZIP library allocates its entry map.
/// Reject ambiguous layouts rather than accepting ZIP64, trailing bytes, or
/// split archives. The reader's unique-count check detects collapsed duplicates.
fn zip_directory(reader: &mut (impl Read + Seek), len: u64) -> Result<(u64, usize), String> {
    const EOCD: usize = 22;
    let tail_size = len.min((EOCD + usize::from(u16::MAX)) as u64) as usize;
    let mut tail = vec![0; tail_size];
    reader
        .seek(SeekFrom::Start(len - tail_size as u64))
        .and_then(|_| reader.read_exact(&mut tail))
        .map_err(|e| format!("cannot read ZIP directory trailer: {e}"))?;
    let mut candidates = tail.windows(EOCD).enumerate().filter(|(index, bytes)| {
        bytes[..4] == [b'P', b'K', 5, 6]
            && index + EOCD + usize::from(u16::from_le_bytes([bytes[20], bytes[21]])) == tail_size
    });
    let (index, eocd) = candidates
        .next()
        .ok_or("ordinary ZIP end-of-directory record is missing")?;
    if candidates.next().is_some() {
        return Err("ambiguous ZIP end-of-directory records".into());
    }
    let u16_at = |i| u16::from_le_bytes([eocd[i], eocd[i + 1]]);
    let u32_at = |i| u32::from_le_bytes([eocd[i], eocd[i + 1], eocd[i + 2], eocd[i + 3]]);
    let entries = usize::from(u16_at(10));
    let size = u64::from(u32_at(12));
    let start = u64::from(u32_at(16));
    let end = len - tail_size as u64 + index as u64;
    if u16_at(4) != 0 || u16_at(6) != 0 || usize::from(u16_at(8)) != entries || start + size != end
    {
        return Err("ZIP must be ordinary single-disk ZIP, without ZIP64 or extra records".into());
    }
    if entries > MAX_ENTRIES || size > MAX_CENTRAL_DIRECTORY_BYTES || entries as u64 * 46 > size {
        return Err("ZIP directory exceeds supported metadata or entry budget".into());
    }
    Ok((start, entries))
}

fn inspect_zip(file: File, len: u64, member: &str) -> Inspection {
    inspect_zip_reader(BufReader::new(file), len, member)
}

fn inspect_zip_reader(mut reader: impl Read + Seek, len: u64, member: &str) -> Inspection {
    let (start, entries) = zip_directory(&mut reader, len)?;
    let config = Config {
        archive_offset: ArchiveOffset::Known(0),
    };
    let mut zip = ZipArchive::with_config(config, reader)
        .map_err(|e| format!("cannot read ZIP directory: {e}"))?;
    if zip.central_directory_start() != start || zip.offset() != 0 {
        return Err("ZIP reader selected an unexpected directory".into());
    }
    if zip.len() != entries || zip.has_duplicate_names() {
        return Err("ZIP directory contains duplicate or ambiguous member names".into());
    }

    let file = zip
        .by_name_with_options(
            member,
            ZipReadOptions::new().enforce_header_consistency(true),
        )
        .map_err(|e| format!("cannot open selected ZIP member: {e}"))?;
    if file.name_raw() != member.as_bytes() {
        return Err("ZIP member name does not match UTF-8 bytes exactly".into());
    }
    // A ZIP written on DOS may have no POSIX file type. Unix metadata must
    // indicate an ordinary file if the type bits were set.
    let mode_type = file.unix_mode().unwrap_or(0) & 0o170000;
    if !file.is_file() || !matches!(mode_type, 0 | 0o100000) {
        return Err("selected ZIP member is not a regular file".into());
    }
    binary::inspect(file.take(MAX_BINARY_PREFIX_BYTES))
}

fn inspect_tar_gz(reader: impl Read, member: &str) -> Inspection {
    let mut archive = tar::Archive::new(BudgetReader {
        inner: MultiGzDecoder::new(reader),
        remaining: MAX_TAR_EXPANDED_BYTES,
    });
    let mut found = None;
    let entries = archive
        .entries()
        .map_err(|e| format!("cannot read TAR directory: {e}"))?
        .raw(true);
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            return Err("TAR entry count exceeds 8192".into());
        }
        let mut entry = entry.map_err(|e| format!("cannot read TAR entry: {e}"))?;
        let entry_type = entry.header().entry_type();
        // Do not buffer potentially large extension records or ignore their
        // path/size overrides. This version supports ordinary TAR entries.
        if entry_type.is_gnu_longname()
            || entry_type.is_gnu_longlink()
            || entry_type.is_gnu_sparse()
            || entry_type.is_pax_local_extensions()
            || entry_type.is_pax_global_extensions()
        {
            return Err("TAR extensions (GNU long names, sparse and PAX) are unsupported".into());
        }
        if entry.path_bytes().as_ref() != member.as_bytes() {
            continue;
        }
        if found.is_some() {
            return Err("TAR contains the selected member more than once".into());
        }
        if !entry_type.is_file() {
            return Err("selected TAR member is not a regular file".into());
        }
        // Save any binary error; keep scanning to detect duplicate names and
        // budget failures instead of accepting the first matching header.
        found = Some(binary::inspect((&mut entry).take(MAX_BINARY_PREFIX_BYTES)));
    }
    found.ok_or_else(|| "selected TAR member not found".to_string())?
}

struct BudgetReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for BudgetReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            return Err(io::Error::other("expanded TAR exceeds 256 MiB budget"));
        }
        let cap = (buf.len() as u64).min(self.remaining) as usize;
        let count = self.inner.read(&mut buf[..cap])?;
        self.remaining -= count as u64;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tar_archive(cases: &[(&str, tar::EntryType)]) -> Vec<u8> {
        let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut builder = tar::Builder::new(encoder);
        for &(path, kind) in cases {
            let mut header = tar::Header::new_ustar();
            header.set_entry_type(kind);
            header.set_mode(0o755);
            header.set_size(0);
            if kind.is_symlink() {
                header.set_link_name("elsewhere").unwrap();
            }
            builder.append_data(&mut header, path, io::empty()).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn tar_does_not_accept_first_of_duplicate_members_or_follow_links() {
        let regular = ("bin/tool", tar::EntryType::Regular);
        let tar = tar_archive(&[regular, regular]);
        assert!(
            inspect_tar_gz(tar.as_slice(), "bin/tool")
                .unwrap_err()
                .contains("more than once")
        );
        let tar = tar_archive(&[("bin/tool", tar::EntryType::Symlink)]);
        assert!(
            inspect_tar_gz(tar.as_slice(), "bin/tool")
                .unwrap_err()
                .contains("not a regular file")
        );
    }

    #[test]
    fn tar_rejects_extension_without_reading_its_data() {
        let tar = tar_archive(&[("PaxHeader", tar::EntryType::XHeader)]);
        assert!(
            inspect_tar_gz(tar.as_slice(), "bin/tool")
                .unwrap_err()
                .contains("extensions")
        );
    }

    #[test]
    fn zip_fails_closed_for_a_selected_symlink_or_missing_member() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .add_symlink(
                "bin/tool",
                "elsewhere",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        let zip = writer.finish().unwrap();
        let len = zip.get_ref().len() as u64;
        assert!(
            inspect_zip_reader(zip.clone(), len, "bin/tool")
                .unwrap_err()
                .contains("not a regular file")
        );
        assert!(inspect_zip_reader(zip, len, "bin/other").is_err());
    }

    #[test]
    fn rejects_noncanonical_member_names() {
        for name in [
            "", "/bin", "./bin", "x/../bin", "x//bin", "x\\bin", "C:/bin", "x\n",
        ] {
            assert!(validate_member(name).is_err(), "{name:?}");
        }
        assert!(validate_member("package/bin/tool.exe").is_ok());
    }

    #[test]
    fn budget_does_not_turn_limit_into_eof() {
        let mut r = BudgetReader {
            inner: &b"abcd"[..],
            remaining: 3,
        };
        let mut buf = [0; 4];
        assert_eq!(r.read(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(r.read(&mut []).unwrap(), 0);
        assert!(r.read(&mut buf).is_err());
    }

    #[test]
    fn zip_preflight_rejects_inconsistent_entry_count() {
        let mut eocd = [0_u8; 22];
        eocd[..4].copy_from_slice(b"PK\x05\x06");
        assert_eq!(zip_directory(&mut Cursor::new(eocd), 22), Ok((0, 0)));
        eocd[8] = 1;
        eocd[10] = 1;
        assert!(zip_directory(&mut Cursor::new(eocd), 22).is_err());
    }
}
