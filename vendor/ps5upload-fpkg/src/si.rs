//! The SI segment: a STORED ZIP appended after the embedded CNT.

use crate::crypto::crc32c;
use crate::{format_err, le16, le32, PkgFile, Result, BLOCK};

const EOCD_SIG: u32 = 0x0605_4b50;
const CENTRAL_SIG: u32 = 0x0201_4b50;
const LOCAL_SIG: u32 = 0x0403_4b50;
const EOCD_LEN: usize = 22;

pub struct Member {
    pub name: String,
    /// Absolute offset of the member's bytes in the package.
    pub offset: u64,
    pub size: u64,
    pub crc32: u32,
}

pub struct Si {
    /// Absolute offset where the ZIP (and the CRC-excluded tail) begins.
    pub zip_start: u64,
    pub members: Vec<Member>,
}

pub fn read(file: &mut PkgFile) -> Result<Option<Si>> {
    let total = file.len();
    if total < EOCD_LEN as u64 {
        return Ok(None);
    }
    let tail_len = total.min(EOCD_LEN as u64 + 0xFFFF);
    let tail_start = total - tail_len;
    let tail = file.read_at(tail_start, tail_len as usize)?;
    let Some(rel) = (0..=tail.len() - EOCD_LEN).rev().find(|&i| {
        le32(&tail, i) == EOCD_SIG && i + EOCD_LEN + usize::from(le16(&tail, i + 20)) == tail.len()
    }) else {
        return Ok(None);
    };
    let entries = le16(&tail, rel + 10) as usize;
    let cd_size = le32(&tail, rel + 12) as u64;
    let cd_off = le32(&tail, rel + 16) as u64;
    let eocd = tail_start + rel as u64;
    if cd_size == 0 || cd_size + cd_off > eocd {
        return Ok(None);
    }
    let cd_abs = eocd - cd_size;
    let zip_start = cd_abs - cd_off;
    // Only metadata belongs in the SI directory. Bound it before any on-disk length allocates.
    if le32(&tail, rel + 4) != 0
        || usize::from(le16(&tail, rel + 8)) != entries
        || cd_size < entries as u64 * 46
        || cd_size > 16 << 20
    {
        return format_err("invalid SI central directory length or entry count");
    }
    let cd = file.read_at(cd_abs, cd_size as usize)?;
    let mut members = Vec::with_capacity(entries);
    let mut names = std::collections::HashSet::new();
    let mut ranges = Vec::with_capacity(entries);
    let mut pos = 0;
    for _ in 0..entries {
        if pos + 46 > cd.len() || le32(&cd, pos) != CENTRAL_SIG {
            return format_err("SI central directory is malformed");
        }
        let h = &cd[pos..];
        let flags = le16(h, 8);
        let crc32 = le32(h, 16);
        let size = u64::from(le32(h, 24));
        let name_len = usize::from(le16(h, 28));
        let len = 46 + name_len + usize::from(le16(h, 30)) + usize::from(le16(h, 32));
        if len > h.len()
            || le16(h, 10) != 0
            || le16(h, 34) != 0
            || flags & !0x0808 != 0
            || u64::from(le32(h, 20)) != size
        {
            return format_err("invalid or unsupported STORED SI member");
        }
        let raw_name = &h[46..46 + name_len];
        let name = std::str::from_utf8(raw_name)
            .map_err(|_| crate::Error::Format("invalid SI member name".into()))?;
        if name.is_empty() || !names.insert(name) {
            return format_err("empty or duplicate SI member name");
        }
        let local = zip_start + u64::from(le32(h, 42));
        if cd_abs.saturating_sub(local) < 30 {
            return format_err(format!(
                "SI member {name} has an invalid local header offset"
            ));
        }
        let lh = file.read_at(local, 30)?;
        if le32(&lh, 0) != LOCAL_SIG
            || le16(&lh, 6) != flags
            || le16(&lh, 8) != 0
            || usize::from(le16(&lh, 26)) != name_len
            || file.read_at(local + 30, name_len)? != raw_name
        {
            return format_err(format!("SI member {name} has an inconsistent local header"));
        }
        let offset = local + 30 + name_len as u64 + u64::from(le16(&lh, 28));
        if offset > cd_abs || size > cd_abs - offset {
            return format_err(format!("SI member {name} exceeds its data region"));
        }
        let mut end = offset + size;
        if flags & 8 == 0 {
            if lh[14..26] != h[16..28] {
                return format_err(format!(
                    "SI member {name} has inconsistent checksum or length"
                ));
            }
        } else {
            let sign = file.read_at(end, 4)?;
            let descriptor = end + if le32(&sign, 0) == 0x0807_4b50 { 4 } else { 0 };
            end = descriptor + 12;
            if end > cd_abs || file.read_at(descriptor, 12)? != h[16..28] {
                return format_err(format!("SI member {name} has an incorrect data descriptor"));
            }
        }
        ranges.push((local, end));
        members.push(Member {
            name: name.into(),
            offset,
            size,
            crc32,
        });
        pos += len;
    }
    ranges.sort_unstable();
    if pos != cd.len() || ranges.windows(2).any(|p| p[0].1 > p[1].0) {
        return format_err("overlapping SI members or incorrect directory length");
    }
    Ok(Some(Si { zip_start, members }))
}

/// Hash a STORED member in bounded pieces.
pub(crate) fn member_crc(
    file: &mut PkgFile,
    member: &Member,
    advance: &mut dyn FnMut(u64) -> Result<()>,
) -> Result<bool> {
    let mut crc = crc32fast::Hasher::new();
    let mut read = 0;
    while read < member.size {
        let len = (member.size - read).min(1024 * 1024);
        crc.update(&file.read_at(member.offset + read, len as usize)?);
        read += len;
        advance(len)?;
    }
    Ok(crc.finalize() == member.crc32)
}

/// CRC-32C of every 64 KiB block before the SI ZIP, little-endian.
pub fn chunk_crc_table(file: &mut PkgFile, zip_start: u64) -> Result<Vec<u8>> {
    chunk_crc_table_controlled(file, zip_start, None)
}

/// [`chunk_crc_table`], stopping with [`crate::Error::Cancelled`] once `cancel` is set: the
/// table reads the whole package.
pub fn chunk_crc_table_controlled(
    file: &mut PkgFile,
    zip_start: u64,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Result<Vec<u8>> {
    let blocks = zip_start.div_ceil(BLOCK);
    let mut out = Vec::with_capacity(blocks as usize * 4);
    let mut start = 0u64;
    while start < zip_start {
        if cancel.is_some_and(crate::workshop::checkpoint) {
            return Err(crate::Error::Cancelled);
        }
        let len = (zip_start - start).min(CRC_BATCH * BLOCK);
        for crc in batch_crcs(file, start, len)? {
            out.extend_from_slice(&crc.to_le_bytes());
        }
        start += len;
    }
    Ok(out)
}

/// Whether `stored` (a `playgo-chunk.crc`) holds the right CRC for a seeded sample of the
/// blocks [`chunk_crc_table`] covers: the first, the last and about 1% (at most 2048, so
/// 128 MiB read). Its length is always checked.
pub fn chunk_crc_sampled(
    file: &mut PkgFile,
    zip_start: u64,
    stored: &[u8],
    seed: u64,
) -> Result<bool> {
    let blocks = zip_start.div_ceil(BLOCK);
    if stored.len() as u64 != blocks * 4 {
        return Ok(false);
    }
    for i in crate::sample::pick(blocks, seed, 2048) {
        let start = i * BLOCK;
        let len = (zip_start - start).min(BLOCK) as usize;
        if crc32c(&file.read_at(start, len)?).to_le_bytes() != stored[i as usize * 4..][..4] {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The CRC32C of each 64 KiB block of `file[start..start + len]` (the last may be short),
/// read at once and computed on every core: each thread takes a contiguous share.
pub(crate) fn batch_crcs(file: &mut PkgFile, start: u64, len: u64) -> Result<Vec<u32>> {
    let batch = file.read_at(start, len as usize)?;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let per = (batch.len().div_ceil(BLOCK as usize))
        .div_ceil(threads)
        .max(1)
        * BLOCK as usize;
    Ok(std::thread::scope(|s| {
        let workers: Vec<_> = batch
            .chunks(per)
            .map(|share| {
                s.spawn(move || share.chunks(BLOCK as usize).map(crc32c).collect::<Vec<_>>())
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    }))
}

/// Blocks [`chunk_crc_table_controlled`] reads per batch (8 MiB).
pub(crate) const CRC_BATCH: u64 = 128;

#[cfg(test)]
mod tests {
    use super::*;

    /// A sampled check matches the full table when it is right, misses a wrong CRC it does
    /// not draw, and always catches a wrong first or last one or a wrong length.
    #[test]
    fn chunk_crc_sampled_checks_its_draw_and_the_length() {
        let path = std::env::temp_dir().join(format!("ps5upload-crc-{}", std::process::id()));
        let bytes: Vec<u8> = (0..BLOCK * 300).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&path, &bytes).unwrap();
        let mut f = PkgFile::open(&path).unwrap();
        let zip_start = BLOCK * 300 - 100;
        let table = chunk_crc_table(&mut f, zip_start).unwrap();
        assert!(chunk_crc_sampled(&mut f, zip_start, &table, 7).unwrap());
        let drawn = crate::sample::pick(300, 7, 2048);
        let hidden = (0..300u64).find(|i| !drawn.contains(i)).unwrap() as usize;
        for (i, caught) in [(hidden, false), (0, true), (299, true)] {
            let mut wrong = table.clone();
            wrong[i * 4] ^= 1;
            assert_eq!(
                !chunk_crc_sampled(&mut f, zip_start, &wrong, 7).unwrap(),
                caught
            );
        }
        assert!(!chunk_crc_sampled(&mut f, zip_start, &table[4..], 7).unwrap());
        let _ = std::fs::remove_file(&path);
    }

    fn sample(name: &str) -> Option<PkgFile> {
        let dir = std::env::var("PS5UPLOAD_SAMPLE_PKGS")
            .unwrap_or_else(|_| "/Volumes/Storage/PS5/pkgs".into());
        let p = std::path::Path::new(&dir).join(name);
        match PkgFile::open(&p) {
            Ok(f) => Some(f),
            Err(_) => {
                eprintln!("skip: {} not present", p.display());
                None
            }
        }
    }

    #[test]
    fn dlc_sample_si_members_and_crc() {
        let Some(mut f) = sample("EP7579-PPSA17599_00-EXP33DLC10000PS5.pkg") else {
            return;
        };
        let si = read(&mut f).unwrap().expect("debug package has an SI ZIP");
        assert_eq!(si.zip_start, 0x130000);
        let names: Vec<&str> = si.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "common/etc/naps_meta_18.dat",
                "common/etc/naps_meta_300.dat",
                "common/etc/naps_meta_301.dat",
                "common/etc/naps_meta_302.dat",
                "common/etc/naps_meta_308.dat",
                "common/etc/pfsimage.xml",
                "common/etc/playgo-chunk.dat",
                "config/EP7579-PPSA17599_00-EXP33DLC10000PS5/playgo-chunk.crc",
            ]
        );
        let crc = si.members.last().unwrap();
        assert_eq!((crc.offset, crc.size), (0x1324d8, 76));
        let stored = f.read_at(crc.offset, crc.size as usize).unwrap();
        assert_eq!(chunk_crc_table(&mut f, si.zip_start).unwrap(), stored);
    }
}
