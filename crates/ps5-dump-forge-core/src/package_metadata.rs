//! Metadata preparation for a package, without writing into the source tree.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use anyhow::{Context, bail, ensure};
use ps5upload_fpkg::build::BuildRequest;
use ps5upload_fpkg::playgo::SourceLayout;
use ps5upload_fpkg::source::SourceTree;
use serde_json::Value;
use sha1::{Digest, Sha1};

use crate::PackageMetadata;
use crate::jobs::Ctx;

const PARAM: &str = "sce_sys/param.json";
const KEYSTONE: &str = "sce_sys/keystone";
const PLAYGO: &str = "sce_sys/playgo-chunk.dat";
const NPBIND: &str = "sce_sys/uds/npbind.dat";
const MAX_METADATA: u64 = 16 << 20;
const MAX_ARTWORK_BYTES: usize = 64 << 20;
const UCP_HEADER: usize = 0x60;
const UCP_ENTRY: usize = 0x40;

pub(crate) fn plain_assets(
    mut tree: Box<dyn SourceTree>,
    ctx: &Ctx,
) -> anyhow::Result<Box<dyn SourceTree>> {
    ensure!(
        ps5upload_fpkg::source::packed_kind(tree.as_mut())?.is_none(),
        "unpack ZSTD or LZ4 assets before building without AMPR/PlayGo emulation"
    );
    let exclude = [
        "ampr_emu.index",
        "fakelib/libsceampr.sprx",
        "fakelib/libsceplaygo.sprx",
        "fakelib2/libsceampr.sprx",
        "fakelib2/libsceplaygo.sprx",
    ];
    let removed: Vec<_> = tree
        .files()
        .iter()
        .filter(|f| exclude.iter().any(|path| f.path.eq_ignore_ascii_case(path)))
        .map(|f| f.path.clone())
        .collect();
    for path in &removed {
        ctx.log(format!("plain assets: left {path} out of the new package"));
    }
    ctx.log("plain assets: automatic AMPR index generation disabled");
    Ok(Box::new(crate::backport::Without::new(tree, &removed)))
}

fn read_metadata(tree: &mut dyn SourceTree, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(size) = tree.files().iter().find(|f| f.path == path).map(|f| f.size) else {
        return Ok(None);
    };
    ensure!(size <= MAX_METADATA, "{path}: metadata file is too large");
    let bytes = tree.read(path).with_context(|| format!("reading {path}"))?;
    ensure!(bytes.len() as u64 == size, "{path}: file size changed");
    Ok(Some(bytes))
}

fn source_chunks(tree: &mut dyn SourceTree) -> anyhow::Result<Option<u16>> {
    let Some(file) = tree.files().iter().find(|f| f.path == PLAYGO) else {
        return Ok(None);
    };
    let size = file.size;
    let header = tree.read_range(PLAYGO, 0, 0x18)?;
    ensure!(
        size >= 0x100
            && header.len() == 0x18
            && &header[..8] == b"plgx\0\x10\0\0"
            && (1..=5).contains(&u16::from_le_bytes(header[0x0e..0x10].try_into().unwrap()))
            && u64::from(u32::from_le_bytes(header[0x10..0x14].try_into().unwrap())) == size,
        "{PLAYGO}: invalid PlayGo header"
    );
    Ok(Some(u16::from_le_bytes(
        header[0x0a..0x0c].try_into().unwrap(),
    )))
}

pub(crate) fn original_layout(
    tree: &mut dyn SourceTree,
) -> anyhow::Result<Option<ps5upload_fpkg::playgo::SourceLayout>> {
    const HASH: &str = "sce_sys/playgo-hash-table.dat";
    const FICM: &str = "sce_sys/playgo-ficm.dat";
    if ![PLAYGO, HASH, FICM]
        .iter()
        .all(|p| tree.files().iter().any(|f| f.path == *p))
    {
        return Ok(None);
    }
    let chunk = read_metadata(tree, PLAYGO)?.context("missing chunk table")?;
    let hash = read_metadata(tree, HASH)?.context("missing PlayGo hash table")?;
    let map = read_metadata(tree, FICM)?.context("missing FICM")?;
    let json = read_metadata(tree, "sce_sys/playgo-scenario.json")?;
    Ok(Some(ps5upload_fpkg::playgo::SourceLayout::parse(
        &chunk,
        &hash,
        &map,
        json.as_deref(),
    )?))
}

fn packed_version(value: Option<&Value>, field: &str) -> anyhow::Result<u64> {
    let Some(value) = value else {
        return Ok(0);
    };
    let digits = value
        .as_str()
        .and_then(|s| s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")))
        .filter(|s| s.len() == 16)
        .with_context(|| format!("{PARAM}: invalid {field}"))?;
    u64::from_str_radix(digits, 16).with_context(|| format!("{PARAM}: invalid {field}"))
}

fn trailer_sdk(tree: &mut dyn SourceTree, path: &str) -> anyhow::Result<Option<u64>> {
    use ps5upload_fpkg::self_repair::{LEGACY_MAGIC, PROSPERO_MAGIC, is_version_records};
    let Some(size) = tree
        .files()
        .iter()
        .find(|f| f.path == path && f.size >= 32)
        .map(|f| f.size)
    else {
        return Ok(None);
    };
    let header = tree.read_range(path, 0, 32)?;
    if header.len() != 32 || (header[..4] != PROSPERO_MAGIC && header[..4] != LEGACY_MAGIC) {
        return Ok(None);
    }
    let boundary = u64::from_le_bytes(header[16..24].try_into().unwrap());
    if !(32..=size).contains(&boundary) {
        return Ok(None);
    }
    let start = boundary - 15;
    if size - start > 64 << 20 {
        return Ok(None);
    }
    let tail = tree.read_range(path, start, (size - start) as usize)?;
    ensure!(
        tail.len() as u64 == size - start,
        "{path}: truncated SDK metadata"
    );
    for skip in (0..=15).rev() {
        let mut records = &tail[skip..];
        if !is_version_records(records) {
            continue;
        }
        let mut highest = 0;
        while !records.is_empty() {
            let len = 4 + usize::from(u16::from_le_bytes([records[2], records[3]]));
            let word = u64::from_be_bytes(records[len - 16..len - 8].try_into().unwrap());
            highest = highest.max(word);
            records = &records[len..];
        }
        let version = highest & 0xffff_0000_0000_0000;
        return Ok((version != 0).then_some(version));
    }
    Ok(None)
}

fn inferred_versions(
    tree: &mut dyn SourceTree,
    eboot: &str,
    sdk_major: Option<u8>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let sdk = trailer_sdk(tree, eboot)?;
    if let Some(major) = sdk_major {
        ensure!(
            (1..=13).contains(&major) && sdk == Some(u64::from(major) << 56),
            "SDK override must match the major/minor version in the .sceversion records of {eboot}"
        );
    }
    let Some(expected) = sdk else {
        return Ok(None);
    };
    let Some(bytes) = read_metadata(tree, PARAM)? else {
        return Ok(None);
    };
    let mut json: Value =
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
            .context("invalid sce_sys/param.json")?;
    let fields = json
        .as_object_mut()
        .context("sce_sys/param.json must contain an object")?;
    let original = packed_version(fields.get("sdkVersion"), "sdkVersion")?;
    let os = packed_version(
        fields.get("requiredSystemSoftwareVersion"),
        "requiredSystemSoftwareVersion",
    )?;
    let sdk_version = if original == 0 || sdk_major.is_some() {
        expected
    } else {
        original
    };
    if sdk_version == original && os >= sdk_version {
        return Ok(None);
    }
    if sdk_version != original {
        fields.insert(
            "sdkVersion".into(),
            Value::String(format!("0x{sdk_version:016X}")),
        );
    }
    if os < sdk_version {
        fields.insert(
            "requiredSystemSoftwareVersion".into(),
            Value::String(format!("0x{sdk_version:016X}")),
        );
    }
    Ok(Some(serde_json::to_vec_pretty(&json)?))
}

/// Findings about the APP profile are separate from the integrity of the existing container.
pub(crate) fn app_findings(tree: &mut dyn SourceTree) -> anyhow::Result<Vec<String>> {
    let Some(eboot) = tree
        .files()
        .iter()
        .find(|f| f.path.eq_ignore_ascii_case("eboot.bin"))
        .map(|f| f.path.clone())
    else {
        return Ok(Vec::new());
    };
    let mut findings = Vec::new();
    if !tree
        .files()
        .iter()
        .any(|f| f.path == KEYSTONE && f.size == 96)
    {
        findings.push("fix15 APP: keystone must be 96 bytes".to_owned());
    }
    if let Some(expected) = trailer_sdk(tree, &eboot)?
        && let Some(bytes) = read_metadata(tree, PARAM)?
    {
        let json: Value =
            serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))?;
        let sdk = packed_version(json.get("sdkVersion"), "sdkVersion")?;
        if sdk & 0xffff_0000_0000_0000 != expected {
            findings.push(format!("fix15 SDK: {sdk:#018X} / {expected:#018X}"));
        }
    }
    Ok(findings)
}

// Only a correctly bound, structurally intact UCP can be repaired.
fn uds_ids(data: &[u8]) -> anyhow::Result<Vec<&str>> {
    ensure!(
        data.len() == 0x214
            && data[..8] == [0xd2, 0x94, 0xa0, 0x18, 0, 0, 0, 1]
            && u32_at(data, 0x0c) as usize == data.len()
            && Sha1::digest(&data[..0x200])[..] == data[0x200..],
        "invalid UDS npbind.dat"
    );
    let entry_size = u32_at(data, 0x14) as usize;
    let count = u32_at(data, 0x1c) as usize;
    ensure!(
        entry_size >= 4 && count <= 0x180 / entry_size,
        "invalid UDS npbind.dat entries"
    );
    data[0x80..0x80 + count * entry_size]
        .chunks_exact(entry_size)
        .map(|entry| {
            let mut records = entry;
            while records.len() >= 4 {
                let tag = u16::from_be_bytes(records[..2].try_into().unwrap());
                if tag == 0 {
                    break;
                }
                let len = usize::from(u16::from_be_bytes(records[2..4].try_into().unwrap()));
                let value = records
                    .get(4..4 + len)
                    .context("truncated UDS binding record")?;
                if tag == 0x10 {
                    let id = value.split(|&b| b == 0).next().unwrap_or_default();
                    ensure!(
                        id.len() == 12
                            && id.starts_with(b"NPWR")
                            && id[9] == b'_'
                            && id[4..9].iter().chain(&id[10..]).all(u8::is_ascii_digit),
                        "invalid UDS NPWR id"
                    );
                    return Ok(std::str::from_utf8(id)?);
                }
                records = &records[4 + len..];
            }
            bail!("missing UDS NPWR id")
        })
        .collect()
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().unwrap())
}

fn ucp_digest(bytes: &[u8], id: &str) -> anyhow::Result<[u8; 20]> {
    ensure!(
        bytes.len() >= UCP_HEADER
            && bytes[..8] == [0xb2, 0x28, 0xc6, 0x0a, 0, 0, 0, 1]
            && u64_at(bytes, 8) == bytes.len() as u64
            && u32_at(bytes, 0x14) as usize == UCP_ENTRY,
        "invalid UCP header"
    );
    let count = u32_at(bytes, 0x10) as usize;
    ensure!(
        count <= (bytes.len() - UCP_HEADER) / UCP_ENTRY,
        "truncated UCP table"
    );
    let end = UCP_HEADER + count * UCP_ENTRY;
    let mut names = HashSet::new();
    for entry in bytes[UCP_HEADER..end].as_chunks::<UCP_ENTRY>().0 {
        let name = entry[..32].split(|&b| b == 0).next().unwrap_or_default();
        ensure!(
            !name.is_empty()
                && name != b"."
                && name != b".."
                && !name.contains(&b'/')
                && !name.contains(&b'\\')
                && names.insert(name),
            "invalid UCP member name"
        );
        let off = u64_at(entry, 0x20);
        let len = u64_at(entry, 0x28);
        ensure!(
            off >= end as u64
                && off
                    .checked_add(len)
                    .is_some_and(|n| n <= bytes.len() as u64),
            "UCP member bounds exceed the file"
        );
        if matches!(
            name,
            b"enum_definition.json" | b"stats_definition.json" | b"stats_extraction.json"
        ) {
            let doc: Value = serde_json::from_slice(&bytes[off as usize..(off + len) as usize])?;
            ensure!(
                doc["npCommunicationId"].as_str() == Some(id),
                "UCP belongs to a different NPWR id"
            );
        }
    }
    ensure!(
        [
            b"enum_definition.json".as_slice(),
            b"events_definition.json",
            b"stats_definition.json",
            b"stats_extraction.json"
        ]
        .iter()
        .all(|name| names.contains(name)),
        "missing required UCP member"
    );
    let mut hash = Sha1::new();
    hash.update(&bytes[..0x1c]);
    hash.update([0; 20]);
    hash.update(&bytes[0x30..]);
    Ok(hash.finalize().into())
}

fn empty_ucp(id: &str) -> anyhow::Result<Vec<u8>> {
    use serde_json::json;
    let members = [
        (
            "enum_definition.json",
            json!({
                "schemaVersion": "1.1", "npCommunicationId": id,
                "enumDefinitionRevision": 1, "enumArray": [],
            }),
        ),
        (
            "events_definition.json",
            json!({
                "configurationId": 54474, "events": [], "nextOffset": 0,
                "previousOffset": 0, "totalItemCount": 0,
            }),
        ),
        (
            "stats_definition.json",
            json!({
                "schemaVersion": "1.1", "npCommunicationId": id,
                "statsDefinitionRevision": 1, "statDefinitionArray": [],
            }),
        ),
        (
            "stats_extraction.json",
            json!({
                "schemaVersion": "1.1", "npCommunicationId": id,
                "statsExtractionRevision": 1, "statsExtractionRuleArray": [],
            }),
        ),
    ];
    let mut bytes = vec![0; UCP_HEADER + UCP_ENTRY * members.len()];
    bytes[..8].copy_from_slice(&[0xb2, 0x28, 0xc6, 0x0a, 0, 0, 0, 1]);
    bytes[0x10..0x14].copy_from_slice(&(members.len() as u32).to_be_bytes());
    bytes[0x14..0x18].copy_from_slice(&(UCP_ENTRY as u32).to_be_bytes());
    for (index, (name, value)) in members.iter().enumerate() {
        let body = serde_json::to_vec(value)?;
        let entry = UCP_HEADER + index * UCP_ENTRY;
        let start = bytes.len();
        bytes[entry..entry + name.len()].copy_from_slice(name.as_bytes());
        bytes[entry + 0x20..entry + 0x28].copy_from_slice(&(start as u64).to_be_bytes());
        bytes[entry + 0x28..entry + 0x30].copy_from_slice(&(body.len() as u64).to_be_bytes());
        bytes.extend_from_slice(&body);
        bytes.resize((bytes.len() + 16) & !15, 0);
    }
    let size = bytes.len() as u64;
    bytes[8..0x10].copy_from_slice(&size.to_be_bytes());
    let digest = ucp_digest(&bytes, id)?;
    bytes[0x1c..0x30].copy_from_slice(&digest);
    Ok(bytes)
}

fn prepare_uds(
    tree: &mut dyn SourceTree,
    with_empty: bool,
    replacements: &mut HashMap<String, Vec<u8>>,
    ctx: &Ctx,
) -> anyhow::Result<()> {
    let Some(binding) = read_metadata(tree, NPBIND)? else {
        return Ok(());
    };
    let ids = match uds_ids(&binding) {
        Ok(ids) => ids,
        Err(error) => {
            ctx.log(format!("UDS: {NPBIND}: {error}"));
            return Ok(());
        }
    };
    for (index, id) in ids.into_iter().enumerate() {
        ctx.check()?;
        let path = format!("sce_sys/uds/uds{index:02}.ucp");
        let reason = match read_metadata(tree, &path)? {
            Some(mut bytes) => match ucp_digest(&bytes, id) {
                Ok(digest) => {
                    if bytes[0x1c..0x30] != digest {
                        bytes[0x1c..0x30].copy_from_slice(&digest);
                        ctx.log(format!("UDS: repaired the digest of {path}"));
                        replacements.insert(path, bytes);
                    }
                    continue;
                }
                Err(error) => error.to_string(),
            },
            None => "file missing".to_string(),
        };
        if with_empty {
            ctx.log(format!(
                "UDS: {path}: {reason}; using an empty archive for {id}"
            ));
            replacements.insert(path, empty_ucp(id)?);
        } else {
            bail!("UDS: {path}: {reason}");
        }
    }
    Ok(())
}

fn presentation_alpha(stem: &str) -> Option<bool> {
    let family = if let Some((family, lang)) = stem.split_once('_') {
        if lang.len() != 2 || !lang.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        family
    } else {
        stem
    };
    match family {
        "icon0" | "pic0" | "pic1" => Some(false),
        "pic2" => Some(true),
        _ => None,
    }
}

fn png_from_dds(bytes: &[u8], alpha: bool) -> anyhow::Result<Vec<u8>> {
    let dds = image_dds::ddsfile::Dds::read(Cursor::new(bytes))?;
    let surface = image_dds::Surface::from_dds(&dds)?;
    ensure!(
        (1..=4096).contains(&surface.width)
            && (1..=4096).contains(&surface.height)
            && surface.layers == 1
            && surface.depth == 1,
        "presentation art must be a single 2D texture of up to 4096 by 4096 pixels"
    );
    let image = surface.decode_layers_mipmaps_rgba8(0..1, 0..1)?;
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, image.width, image.height);
    encoder.set_depth(png::BitDepth::Eight);
    if alpha {
        encoder.set_color(png::ColorType::Rgba);
        encoder.write_header()?.write_image_data(&image.data)?;
    } else {
        encoder.set_color(png::ColorType::Rgb);
        let rgb: Vec<u8> = image
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|pixel| pixel[..3].iter().copied())
            .collect();
        encoder.write_header()?.write_image_data(&rgb)?;
    }
    Ok(png)
}

fn required_png_header(header: &[u8], alpha: bool) -> bool {
    header.len() == 26
        && header[..16] == *b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR"
        && header[24] == 8
        && header[25] == if alpha { 6 } else { 2 }
}

fn prepare_artwork(
    tree: &mut dyn SourceTree,
    replacements: &mut HashMap<String, Vec<u8>>,
    ctx: &Ctx,
) -> anyhow::Result<()> {
    let inputs: Vec<_> = tree
        .files()
        .iter()
        .filter_map(|file| {
            let (stem, ext) = file.path.strip_prefix("sce_sys/")?.rsplit_once('.')?;
            if !ext.eq_ignore_ascii_case("dds") {
                return None;
            }
            let stem = stem.to_ascii_lowercase();
            let alpha = presentation_alpha(&stem)?;
            Some((file.path.clone(), format!("sce_sys/{stem}.png"), alpha))
        })
        .collect();
    let repairable: HashSet<_> = inputs.iter().map(|(_, png, _)| png.clone()).collect();
    let unpaired: Vec<_> = tree
        .files()
        .iter()
        .filter_map(|f| {
            let normalized = f.path.to_ascii_lowercase();
            let stem = normalized.strip_prefix("sce_sys/")?.strip_suffix(".png")?;
            let alpha = presentation_alpha(stem)?;
            (!repairable.contains(&normalized)).then(|| (f.path.clone(), alpha))
        })
        .collect();
    for (path, alpha) in unpaired {
        ctx.check()?;
        ensure!(
            required_png_header(&tree.read_range(&path, 0, 26)?, alpha),
            "{path} must be an 8-bit {} PNG; no matching DDS is available",
            if alpha { "RGBA" } else { "RGB" }
        );
    }
    let mut total = 0;
    for (dds, png, alpha) in inputs {
        ctx.check()?;
        let existing = tree
            .files()
            .iter()
            .find(|file| file.path.eq_ignore_ascii_case(&png))
            .map(|file| file.path.clone());
        if let Some(path) = &existing {
            let header = tree.read_range(path, 0, 26)?;
            if required_png_header(&header, alpha) {
                continue;
            }
        }
        let bytes = read_metadata(tree, &dds)?.with_context(|| format!("missing {dds}"))?;
        let result =
            png_from_dds(&bytes, alpha).with_context(|| format!("recovering {png} from {dds}"))?;
        total += result.len();
        ensure!(
            result.len() as u64 <= MAX_METADATA && total <= MAX_ARTWORK_BYTES,
            "recovered presentation art exceeds Forge's metadata limits"
        );
        let out = existing.unwrap_or(png);
        ctx.log(format!("presentation: recovered {out} from {dds}"));
        replacements.insert(out, result);
    }
    Ok(())
}

/// SDK 2.79's conservative estimate for the package-size attributes of native applications.
fn size_profile(bytes: u64, files: u64, mount: u64) -> anyhow::Result<(u64, u64, u64)> {
    ensure!(mount <= 2, "invalid kernel.addcontMountLevel");
    let estimate = bytes
        .saturating_add(bytes.div_ceil(100).max(512 << 20))
        .saturating_add(files.saturating_mul(4096));
    let mount = if mount == 2 && estimate > 97_945_387_008 {
        1
    } else {
        mount
    };
    let mount = if mount == 1 && estimate > 195_878_191_104 {
        0
    } else {
        mount
    };
    let attribute = if mount == 2 || estimate <= 162_514_599_936 {
        0
    } else if estimate <= 195_878_191_104 {
        1
    } else {
        2
    };
    ensure!(
        attribute != 2 || files <= 500_000,
        "SDK 2.79 large-package level 2 supports at most 500000 files"
    );
    Ok((attribute, mount, estimate))
}

fn prepare_size(
    tree: &mut dyn SourceTree,
    replacements: &mut HashMap<String, Vec<u8>>,
    layout: &SourceLayout,
    ctx: &Ctx,
) -> anyhow::Result<()> {
    let source = match replacements.get(PARAM) {
        Some(p) => p.clone(),
        None => read_metadata(tree, PARAM)?.context("missing param.json")?,
    };
    let mut doc: Value =
        serde_json::from_slice(source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&source))?;
    if doc["applicationCategoryType"].as_u64() != Some(0) {
        return Ok(());
    }
    let original_mount = match doc["kernel"].get("addcontMountLevel") {
        None => 0,
        Some(v) => v.as_u64().context("invalid kernel.addcontMountLevel")?,
    };
    let mut sizes: HashMap<&str, u64> = tree
        .files()
        .iter()
        .map(|f| (f.path.as_str(), f.size))
        .collect();
    sizes.extend(
        replacements
            .iter()
            .map(|(p, b)| (p.as_str(), b.len() as u64)),
    );
    for path in [
        PARAM,
        PLAYGO,
        "sce_sys/playgo-ficm.dat",
        "sce_sys/playgo-hash-table.dat",
        "sce_sys/playgo-scenario.json",
    ] {
        sizes.remove(path);
    }
    sizes.retain(|p, _| {
        (ps5upload_fpkg::sdk_rules::excluded(p).is_none() || layout.owns_language_file(p))
            && !(p.starts_with("sce_sys/") && (p.ends_with(".dds") || p.ends_with(".auth_info")))
    });
    let files = sizes.len() as u64 + 2;
    let bytes = sizes
        .values()
        .fold(layout.scenario_json.len() as u64, |n, v| {
            n.saturating_add(*v)
        });
    let (attribute, mount, estimated) = size_profile(bytes, files, original_mount)?;
    ctx.log(format!("SDK 2.79 size estimate: {estimated} bytes, attributePub={attribute}, addcontMountLevel={mount}"));
    if estimated > 260_436_918_272 {
        ctx.log("estimated size exceeds SDK 2.79 level 2; final compressed size determines whether the image fits");
    }
    let changed = doc["attributePub"].as_u64() != Some(attribute)
        || mount != original_mount
        || doc["kernel"].get("appSizeInGib").is_some();
    if changed {
        doc["attributePub"] = Value::from(attribute);
        if mount != original_mount {
            doc["kernel"]["addcontMountLevel"] = Value::from(mount);
        }
        if let Some(k) = doc["kernel"].as_object_mut() {
            k.remove("appSizeInGib");
        }
        replacements.insert(PARAM.into(), serde_json::to_vec_pretty(&doc)?);
    }
    Ok(())
}

pub(crate) fn prepare(
    mut tree: Box<dyn SourceTree>,
    options: &PackageMetadata,
    request: &mut BuildRequest,
    ctx: &Ctx,
) -> anyhow::Result<Box<dyn SourceTree>> {
    let eboot = tree
        .files()
        .iter()
        .find(|f| f.path.eq_ignore_ascii_case("eboot.bin"))
        .map(|f| f.path.clone());
    let mut replacements = HashMap::new();
    if let Some(eboot) = eboot {
        ensure!(
            tree.files()
                .iter()
                .any(|f| f.path == KEYSTONE && f.size == 96),
            "source metadata: {KEYSTONE} is required and must be 96 bytes"
        );
        let source_layout = if options.playgo_languages.is_some() {
            None
        } else {
            original_layout(tree.as_mut())?
        };
        let layout = if let Some(layout) = source_layout.filter(|p| p.has_file_assignments()) {
            ctx.log(format!(
                "PlayGo: preserving the source file map, languages and scenarios ({} chunks)",
                layout.chunk_count()
            ));
            layout
        } else {
            let n = source_chunks(tree.as_mut())?
                .or(options.playgo_chunks)
                .unwrap_or(100);
            let json = read_metadata(tree.as_mut(), "sce_sys/playgo-scenario.json")?;
            let param = read_metadata(tree.as_mut(), PARAM)?.unwrap_or_default();
            let doc: Value =
                serde_json::from_slice(param.strip_prefix(&[239, 187, 191]).unwrap_or(&param))?;
            let language = doc["localizedParameters"]["defaultLanguage"]
                .as_str()
                .unwrap_or("en-US");
            let (layout, members) = SourceLayout::fallback(
                n,
                json.as_deref(),
                language,
                options.playgo_languages.as_deref(),
            )?;
            ctx.log(format!("PlayGo: no usable source file map; {n} chunks, ordinary files in chunk 0, {} language members",members.len()));
            for path in members {
                if let Some(f) = tree
                    .files()
                    .iter()
                    .find(|f| f.path.eq_ignore_ascii_case(&path))
                {
                    ensure!(
                        f.path == path
                            && f.size == 1 << 20
                            && tree.read(&path)?.iter().all(|b| *b == 0),
                        "PlayGo language member collides with source file {path}"
                    );
                } else {
                    replacements.insert(path, vec![0; 1 << 20]);
                }
            }
            layout
        };
        request.playgo_chunks = layout.chunk_count();
        request.playgo_layout = Some(std::sync::Arc::new(layout));
        if let Some(param) = inferred_versions(tree.as_mut(), &eboot, options.sdk_major)? {
            ctx.log("param.json: synchronized SDK and system software metadata");
            replacements.insert(PARAM.to_string(), param);
        }
    } else if options.playgo_chunks.is_some()
        || options.sdk_major.is_some()
        || options.playgo_languages.is_some()
    {
        bail!("PlayGo and SDK settings require an application with eboot.bin");
    }
    prepare_uds(tree.as_mut(), options.empty_uds, &mut replacements, ctx)?;
    prepare_artwork(tree.as_mut(), &mut replacements, ctx)?;
    if let Some(layout) = &request.playgo_layout {
        prepare_size(tree.as_mut(), &mut replacements, layout, ctx)?;
    }
    if request.playgo_layout.is_some() {
        let metadata: Vec<_> = [
            PLAYGO,
            "sce_sys/playgo-hash-table.dat",
            "sce_sys/playgo-ficm.dat",
            "sce_sys/playgo-scenario.json",
        ]
        .iter()
        .map(|p| p.to_string())
        .collect();
        tree = Box::new(crate::backport::Without::new(tree, &metadata));
    }
    Ok(crate::metadata::overlay_files(tree, replacements))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_profile_reports_a_missing_or_truncated_keystone() {
        use ps5upload_fpkg::source::FolderSource;
        let dir = std::env::temp_dir().join(format!("forge-profile-audit-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sce_sys")).unwrap();
        std::fs::write(dir.join("eboot.bin"), b"example").unwrap();
        let findings = || app_findings(&mut FolderSource::open(&dir).unwrap()).unwrap();
        assert_eq!(findings(), ["fix15 APP: keystone must be 96 bytes"]);
        std::fs::write(dir.join(KEYSTONE), [0; 95]).unwrap();
        assert_eq!(findings(), ["fix15 APP: keystone must be 96 bytes"]);
        std::fs::write(dir.join(KEYSTONE), [0; 96]).unwrap();
        assert!(findings().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sdk_uses_highest_sceversion_even_at_a_shifted_boundary() {
        use ps5upload_fpkg::source::FolderSource;
        let dir = std::env::temp_dir().join(format!("forge-sdk-records-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("eboot.bin");
        for major in [10u64, 13] {
            let mut data = vec![0u8; 32];
            data[..4].copy_from_slice(&ps5upload_fpkg::self_repair::PROSPERO_MAGIC);
            data[16..24].copy_from_slice(&39u64.to_le_bytes());
            for ver in [1u64 << 56, (major << 56) | 0x0000_ffff_ffff, 2u64 << 56] {
                data.extend([0, 0, 20, 0, 8, b'S', b'V', b':']);
                data.extend(ver.to_be_bytes());
                data.extend(ver.to_be_bytes());
            }
            std::fs::write(&path, &data).unwrap();
            assert_eq!(
                trailer_sdk(&mut FolderSource::open(&dir).unwrap(), "eboot.bin").unwrap(),
                Some(major << 56)
            );
            let end = data.len();
            data[end - 1] ^= 1;
            std::fs::write(&path, &data).unwrap();
            assert_eq!(
                trailer_sdk(&mut FolderSource::open(&dir).unwrap(), "eboot.bin").unwrap(),
                None
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sdk279_large_images_use_mount_levels_that_fit() {
        assert_eq!(size_profile(5 << 30, 500, 2).unwrap().0, 0);
        let (attribute, mount, _) = size_profile(165 << 30, 1000, 2).unwrap();
        assert_eq!((attribute, mount), (1, 1));
        let (attribute, mount, _) = size_profile(205 << 30, 500000, 2).unwrap();
        assert_eq!((attribute, mount), (2, 0));
        assert!(size_profile(205 << 30, 500001, 1).is_err());
    }

    #[test]
    fn empty_uds_archive_agrees_with_its_binding_and_checksum() {
        let id = "NPWR12345_00";
        let archive = empty_ucp(id).unwrap();
        assert_eq!(ucp_digest(&archive, id).unwrap(), archive[0x1c..0x30]);
        assert!(ucp_digest(&archive, "NPWR54321_00").is_err());
    }

    #[test]
    fn presentation_dds_decodes_to_rgb_or_rgba() {
        // One red BC1 block, with an ordinary DDS header.
        let mut dds = [0u8; 136];
        dds[..4].copy_from_slice(b"DDS ");
        let mut put = |offset: usize, value: u32| {
            dds[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(4, 124);
        put(8, 0x81007);
        put(12, 4);
        put(16, 4);
        put(20, 8);
        put(76, 32);
        put(80, 4);
        put(108, 0x1000);
        dds[84..88].copy_from_slice(b"DXT1");
        dds[128..130].copy_from_slice(&0xf800u16.to_le_bytes());
        for (alpha, channels) in [(false, 3), (true, 4)] {
            let bytes = png_from_dds(&dds, alpha).unwrap();
            assert_eq!(bytes[25], if alpha { 6 } else { 2 });
            let mut reader = png::Decoder::new(Cursor::new(bytes)).read_info().unwrap();
            let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
            let info = reader.next_frame(&mut pixels).unwrap();
            assert_eq!(info.buffer_size(), 16 * channels);
            assert_eq!(pixels[..3], [255, 0, 0]);
            if alpha {
                assert_eq!(pixels[3], 255);
            }
        }
    }
}
