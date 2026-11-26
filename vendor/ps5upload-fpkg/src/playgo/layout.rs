//! Reuse a source game's logical PlayGo layout while placing the new image's own extents.
use super::{ficm, hash_table, put16, put32, put64, PlayGo};
use crate::cnt_write::SCENARIO_LANGUAGES;
use crate::{flt, format_err, Error, Result, BLOCK};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    sync::Arc,
};

pub const MAX_SOURCE_CHUNKS: usize = 800;
const MAX_SCENARIOS: usize = 5;

fn invalid(detail: &str) -> Error {
    Error::Format(format!("source PlayGo: {detail}"))
}
fn le16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}
fn le32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}
fn le64(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}
fn label(data: &[u8], offset: u32) -> Result<String> {
    let bytes = data
        .get(offset as usize..)
        .and_then(|s| s.iter().position(|b| *b == 0).map(|i| &s[..i]))
        .ok_or_else(|| invalid("unterminated label"))?;
    let s = std::str::from_utf8(bytes).map_err(|_| invalid("label is not UTF-8"))?;
    if s.chars().any(|c| {
        (c < ' ' && !matches!(c, '\n' | '\r' | '\t')) || matches!(c, '\u{fffe}' | '\u{ffff}')
    }) {
        return Err(invalid("invalid XML character in label"));
    }
    Ok(s.to_owned())
}

#[derive(Debug)]
pub(crate) struct Chunk {
    pub name: String,
    pub mask: u64,
    pub flag: u8,
    pub locus: u8,
    pub disps: u16,
}
#[derive(Debug)]
pub(crate) struct Scenario {
    pub name: String,
    pub binary_type: u8,
    pub initial: usize,
    pub ids: Vec<u16>,
    pub kind: String,
}
#[derive(Debug)]
pub struct SourceLayout {
    header: [u8; 256],
    tables: [Vec<u8>; 7],
    seed: u64,
    key: u64,
    map: Vec<(u64, u16)>,
    pub(crate) chunks: Vec<Chunk>,
    pub(crate) scenarios: Vec<Scenario>,
    pub(crate) default_scenario: usize,
    pub(crate) default_language: usize,
    pub(crate) language_mask: u64,
    pub scenario_json: Vec<u8>,
}

fn language_index(name: &str) -> Option<usize> {
    SCENARIO_LANGUAGES
        .iter()
        .position(|l| l.eq_ignore_ascii_case(name))
}
fn language_bit(index: usize) -> u64 {
    1u64 << (63 - index)
}

fn serialize(mut dat: Vec<u8>, tables: &[Vec<u8>; 7]) -> Vec<u8> {
    for (i, table) in tables.iter().enumerate() {
        let start = dat.len();
        put32(&mut dat, 0xc0 + i * 8, start as u32);
        put32(&mut dat, 0xc4 + i * 8, table.len() as u32);
        dat.extend_from_slice(table);
        dat.resize(dat.len().next_multiple_of(16), 0);
    }
    let size = dat.len();
    put32(&mut dat, 0x10, size as u32);
    dat
}

impl SourceLayout {
    /// fix15's fallback places ordinary data in chunk zero and creates one zero-filled
    /// 1-MiB language member per configured language. The caller supplies those files.
    pub fn fallback(
        n: u16,
        input: Option<&[u8]>,
        fallback_language: &str,
        requested_languages: Option<&str>,
    ) -> Result<(Self, Vec<String>)> {
        if !(1..=MAX_SOURCE_CHUNKS as u16).contains(&n) {
            return Err(invalid("expected 1 through 800 chunks"));
        }
        let lang = language_index(fallback_language)
            .map(|i| SCENARIO_LANGUAGES[i])
            .unwrap_or("en-US");
        let mut bytes = input.map_or_else(
            || crate::cnt_write::playgo_scenario_json(Some(lang)),
            |r| r.strip_prefix(b"\xef\xbb\xbf").unwrap_or(r).to_vec(),
        );
        let mut doc: Value =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid playgo-scenario.json"))?;
        if let Some(value) = requested_languages {
            let languages = value
                .split(',')
                .map(|code| {
                    language_index(code.trim())
                        .map(|i| SCENARIO_LANGUAGES[i])
                        .ok_or_else(|| invalid("unknown PlayGo language code"))
                })
                .collect::<Result<Vec<_>>>()?;
            if !doc.is_object() {
                return Err(invalid("expected a scenario JSON object"));
            }
            let prior = doc
                .get("chunkDefaultLanguage")
                .unwrap_or(&doc["scenarioDefaultLanguage"])
                .as_str()
                .and_then(language_index)
                .map(|i| SCENARIO_LANGUAGES[i]);
            let default = prior.filter(|l| languages.contains(l)).unwrap_or_else(|| {
                if languages.contains(&"en-US") {
                    "en-US"
                } else {
                    languages[0]
                }
            });
            doc["chunkDefaultLanguage"] = json!(default);
            doc["chunkSupportedLanguages"] = json!(languages);
            bytes = serde_json::to_vec(&doc).map_err(|_| invalid("cannot encode scenario JSON"))?;
        }
        let scenarios = doc["scenarios"]
            .as_array()
            .filter(|s| (1..=MAX_SCENARIOS).contains(&s.len()))
            .ok_or_else(|| invalid("invalid JSON scenario array"))?;
        let default = doc["scenarioDefaultLanguage"]
            .as_str()
            .and_then(language_index)
            .ok_or_else(|| invalid("invalid default language"))?;
        let languages: Vec<usize> = if let Some(list) = doc.get("chunkSupportedLanguages") {
            list.as_array()
                .ok_or_else(|| invalid("invalid chunk language list"))?
                .iter()
                .map(|l| {
                    l.as_str()
                        .and_then(language_index)
                        .ok_or_else(|| invalid("invalid language code"))
                })
                .collect::<Result<_>>()?
        } else {
            let chunk_default = doc["chunkDefaultLanguage"]
                .as_str()
                .and_then(language_index)
                .unwrap_or(default);
            let mut langs = vec![chunk_default];
            for (i, language) in SCENARIO_LANGUAGES.iter().enumerate() {
                if i != chunk_default && scenarios.iter().any(|s| s.get(*language).is_some()) {
                    langs.push(i);
                }
            }
            langs
        };
        let supported = languages.iter().fold(0, |a, &i| a | language_bit(i));
        if languages.is_empty() || supported.count_ones() as usize != languages.len() {
            return Err(invalid("empty or duplicate chunk languages"));
        }
        let dat = super::chunk_dat(
            "000000000000000000000000000000000000",
            &vec![Vec::new(); n as usize],
            &[],
            true,
        );
        let mut header = dat[..256].to_vec();
        let mut tables: [Vec<u8>; 7] = std::array::from_fn(|i| {
            let p = le32(&dat, 0xc0 + i * 8) as usize;
            dat[p..p + le32(&dat, 0xc4 + i * 8) as usize].to_vec()
        });
        let mut ids = Vec::new();
        let mut members = Vec::new();
        let mut masks = vec![0; n as usize];
        for (j, &i) in languages.iter().enumerate() {
            let chunk = ((j + 1) as u16).min(n - 1);
            let name = format!(
                "playgo-languages/{:02}-{}.bin",
                j + 1,
                SCENARIO_LANGUAGES[i]
            );
            ids.push((flt::hash_path(&name), chunk));
            members.push(name);
            masks[chunk as usize] |= language_bit(i);
        }
        for (row, mask) in tables[0].as_chunks_mut::<32>().0.iter_mut().zip(masks) {
            put64(row, 0x10, if mask == 0 { supported } else { mask });
        }
        let mut attrs = Vec::new();
        let mut lists = Vec::new();
        let mut labels = Vec::new();
        for id in 0..scenarios.len() {
            let s = scenarios
                .iter()
                .find(|s| s["id"].as_u64() == Some(id as u64))
                .ok_or_else(|| invalid("missing scenario ID"))?;
            if s["type"].as_str() != Some("playmode") {
                return Err(invalid(
                    "a non-playmode scenario needs its binary source layout",
                ));
            }
            let name = s
                .get(SCENARIO_LANGUAGES[default])
                .and_then(|l| l["title"].as_str())
                .map(str::to_owned)
                .unwrap_or_else(|| format!("Scenario #{id}"));
            let mut row = [0; 32];
            row[0] = 0x21;
            put16(&mut row, 0x14, n);
            put16(&mut row, 0x16, n);
            put32(&mut row, 0x18, lists.len() as u32);
            put32(&mut row, 0x1c, labels.len() as u32);
            for k in 0..n {
                lists.extend(k.to_le_bytes());
            }
            labels.extend(name.bytes());
            labels.push(0);
            attrs.extend(row);
        }
        tables[4] = attrs;
        tables[5] = lists;
        tables[6] = labels;
        put16(&mut header, 0xe, scenarios.len() as u16);
        if let Some(id) = doc["scenarioDefaultId"]
            .as_u64()
            .filter(|i| *i < scenarios.len() as u64)
        {
            put16(&mut header, 0x14, id as u16);
        }
        ids.sort_unstable_by_key(|e| e.0);
        let layout = Self::parse(
            &serialize(header, &tables),
            &hash_table(&ids),
            &ficm(&ids),
            Some(&bytes),
        )?;
        Ok((layout, members))
    }

    /// A language payload intentionally placed by this profile. Other generated leftovers stay out.
    pub fn owns_language_file(&self, path: &str) -> bool {
        path.split_once('/')
            .is_some_and(|(root, _)| root.eq_ignore_ascii_case("playgo-languages"))
            && self.mapped(self.hash(path)).is_some()
    }

    pub fn has_file_assignments(&self) -> bool {
        self.chunk_count() == 1 || self.map.iter().any(|e| e.1 != 0)
    }

    pub fn scenario_count(&self) -> usize {
        self.scenarios.len()
    }

    pub fn chunk_count(&self) -> u16 {
        self.chunks.len() as u16
    }
    pub fn parse(
        chunk: &[u8],
        hashes: &[u8],
        ficm: &[u8],
        scenario_json: Option<&[u8]>,
    ) -> Result<Self> {
        if chunk.len() < 0x100
            || &chunk[..8] != b"plgx\0\x10\0\0"
            || le32(chunk, 0x10) as usize != chunk.len()
        {
            return Err(invalid("invalid playgo-chunk.dat header"));
        }
        let n = le16(chunk, 0xa) as usize;
        let ns = le16(chunk, 0xe) as usize;
        if !(1..=MAX_SOURCE_CHUNKS).contains(&n)
            || !(1..=MAX_SCENARIOS).contains(&ns)
            || le16(chunk, 8) != 1
        {
            return Err(invalid("unsupported image, chunk or scenario count"));
        }
        let mut tables: [Vec<u8>; 7] = Default::default();
        let mut end = 0x100;
        for (i, t) in tables.iter_mut().enumerate() {
            let start = le32(chunk, 0xc0 + i * 8) as usize;
            let size = le32(chunk, 0xc4 + i * 8) as usize;
            if start < end
                || !start.is_multiple_of(16)
                || size > chunk.len().saturating_sub(start)
                || start > chunk.len()
            {
                return Err(invalid("section outside playgo-chunk.dat or overlapping"));
            }
            end = start + size;
            *t = chunk[start..end].to_vec();
        }
        if tables[0].len() != 32 * n
            || !tables[1].len().is_multiple_of(4)
            || tables[3].len() != 16 * le16(chunk, 0x20) as usize
            || tables[4].len() != 32 * ns
            || !tables[5].len().is_multiple_of(2)
        {
            return Err(invalid("inconsistent table lengths"));
        }
        let mut chunks = Vec::with_capacity(n);
        for row in tables[0].as_chunks::<32>().0.iter() {
            let start = le32(row, 0x18) as usize;
            let count = le32(row, 4) as usize;
            let references = tables[1]
                .get(start..)
                .filter(|_| start.is_multiple_of(4))
                .and_then(|b| b.get(..count.checked_mul(4)?))
                .ok_or_else(|| invalid("invalid chunk extent list"))?;
            if references
                .as_chunks::<4>()
                .0
                .iter()
                .any(|b| le32(b, 0) as usize >= tables[3].len() / 16)
            {
                return Err(invalid("unknown extent"));
            }
            chunks.push(Chunk {
                name: label(&tables[2], le32(row, 0x1c))?,
                mask: le64(row, 0x10),
                flag: row[0],
                locus: row[2],
                disps: le16(row, 8),
            });
        }
        let mut scenarios = Vec::with_capacity(ns);
        for row in tables[4].as_chunks::<32>().0.iter() {
            let start = le32(row, 0x18) as usize;
            let initial = le16(row, 0x14) as usize;
            let count = le16(row, 0x16) as usize;
            let list = tables[5]
                .get(start..)
                .filter(|_| start.is_multiple_of(2) && initial <= count && count <= n)
                .and_then(|b| b.get(..count * 2))
                .ok_or_else(|| invalid("invalid scenario chunk list"))?;
            let ids: Vec<u16> = list.as_chunks::<2>().0.iter().map(|b| le16(b, 0)).collect();
            let mut seen = HashSet::new();
            if ids.iter().any(|&k| k as usize >= n || !seen.insert(k)) {
                return Err(invalid("invalid or repeated scenario chunk"));
            }
            scenarios.push(Scenario {
                name: label(&tables[6], le32(row, 0x1c))?,
                binary_type: row[0],
                initial,
                ids,
                kind: "playmode".into(),
            });
        }
        if hashes.len() < 0x38
            || le32(hashes, 0) != 1
            || le32(hashes, 8) != 0x38
            || &hashes[0x18..0x1c] != b"\x7fFLT"
            || ficm.len() < 16
            || le32(ficm, 0) != 1
            || le32(ficm, 8) != 16
        {
            return Err(invalid("invalid hash or FICM header"));
        }
        let files = le32(hashes, 0x24) as u64;
        if hashes.len() as u64 != 0x38 + 8 * files
            || u64::from(le32(hashes, 12)) != 8 * files
            || ficm.len() as u64 != 16 + 2 * files
            || u64::from(le32(ficm, 12)) != 2 * files
        {
            return Err(invalid("hash and FICM entry counts disagree"));
        }
        let mut map = Vec::with_capacity(files as usize);
        for (hash, id) in hashes[0x38..]
            .as_chunks::<8>()
            .0
            .iter()
            .zip(ficm[16..].as_chunks::<2>().0.iter())
        {
            let (h, k) = (le64(hash, 0), le16(id, 0));
            if k as usize >= n || map.last().is_some_and(|&(previous, _)| previous >= h) {
                return Err(invalid("unsorted hash table or invalid file chunk id"));
            }
            map.push((h, k));
        }
        // Source physical spans are validated above and never copied into the output image.
        tables[1] = Vec::new();
        tables[3] = Vec::new();
        let mut layout = Self {
            header: chunk[..256].try_into().unwrap(),
            tables,
            seed: le64(hashes, 0x28),
            key: le64(hashes, 0x30),
            map,
            chunks,
            scenarios,
            default_scenario: 0,
            default_language: 1,
            language_mask: u64::MAX,
            scenario_json: Vec::new(),
        };
        layout.set_scenario_json(scenario_json)?;
        Ok(layout)
    }

    fn set_scenario_json(&mut self, input: Option<&[u8]>) -> Result<()> {
        let bytes = if let Some(raw) = input {
            raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw).to_vec()
        } else {
            let mask = self.chunks.iter().fold(0, |acc, c| acc | c.mask);
            let mut languages: Vec<_> = SCENARIO_LANGUAGES
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & language_bit(*i) != 0)
                .map(|(_, l)| *l)
                .collect();
            if languages.is_empty() {
                languages.push("en-US");
            }
            let default = if languages.contains(&"en-US") {
                "en-US"
            } else {
                languages[0]
            };
            let scenarios: Vec<_> = self
                .scenarios
                .iter()
                .enumerate()
                .map(|(id, s)| {
                    let mut v = json!({"id":id,"type":"playmode"});
                    for l in &languages {
                        v[*l] = json!({"title":s.name,"description":s.name});
                    }
                    v
                })
                .collect();
            serde_json::to_vec(&json!({"scenarioCount":scenarios.len(),"scenarioDefaultId":0,"scenarioDefaultLanguage":default,
                "chunkDefaultLanguage":default,"chunkSupportedLanguages":languages,"scenarios":scenarios})).map_err(|_|invalid("cannot encode scenario JSON"))?
        };
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|e| invalid(&format!("invalid playgo-scenario.json: {e}")))?;
        let count = self.scenarios.len();
        if doc["scenarioCount"].as_u64() != Some(count as u64) {
            return Err(invalid("JSON and binary scenario counts differ"));
        }
        self.default_scenario = doc["scenarioDefaultId"]
            .as_u64()
            .filter(|v| *v < count as u64)
            .ok_or_else(|| invalid("invalid default scenario ID"))?
            as usize;
        let fallback = doc["scenarioDefaultLanguage"]
            .as_str()
            .and_then(language_index)
            .ok_or_else(|| invalid("unsupported scenario default language"))?;
        self.default_language = match doc.get("chunkDefaultLanguage") {
            Some(v) => v
                .as_str()
                .and_then(language_index)
                .ok_or_else(|| invalid("unsupported chunk default language"))?,
            None => fallback,
        };
        self.language_mask = if let Some(langs) = doc.get("chunkSupportedLanguages") {
            let mut mask = 0;
            for l in langs
                .as_array()
                .ok_or_else(|| invalid("invalid chunkSupportedLanguages"))?
            {
                let index = l
                    .as_str()
                    .and_then(language_index)
                    .ok_or_else(|| invalid("unknown chunk language"))?;
                mask |= language_bit(index);
            }
            if mask & language_bit(self.default_language) == 0 {
                return Err(invalid("default chunk language is not supported"));
            }
            mask
        } else {
            self.chunks.iter().fold(0, |v, c| v | c.mask)
        };
        let values = doc["scenarios"]
            .as_array()
            .filter(|s| s.len() == count)
            .ok_or_else(|| invalid("invalid JSON scenario array"))?;
        let mut seen = HashSet::new();
        for value in values {
            let id = value["id"]
                .as_u64()
                .filter(|id| *id < count as u64 && seen.insert(*id))
                .ok_or_else(|| invalid("invalid JSON scenario ID"))?;
            let kind = value["type"]
                .as_str()
                .filter(|k| {
                    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .ok_or_else(|| invalid("invalid scenario type"))?;
            self.scenarios[id as usize].kind = kind.into();
        }
        self.scenario_json = bytes;
        Ok(())
    }

    fn hash(&self, path: &str) -> u64 {
        flt::hash_with_seeds(
            path.trim_start_matches('/').to_ascii_uppercase().as_bytes(),
            self.seed,
            self.key,
        )
    }
    fn mapped(&self, hash: u64) -> Option<u16> {
        self.map
            .binary_search_by_key(&hash, |e| e.0)
            .ok()
            .map(|i| self.map[i].1)
    }
    pub(super) fn build(
        self: &Arc<Self>,
        content_id: &str,
        files: &[(String, u64, u64)],
        end: u64,
    ) -> Result<PlayGo> {
        if content_id.len() != 36 || end == 0 {
            return format_err("invalid PlayGo content id or image size");
        }
        let mut entries = Vec::with_capacity(files.len());
        let mut events = Vec::with_capacity(files.len() * 2);
        for (path, at, size) in files {
            let h = self.hash(path);
            let k = self
                .mapped(h)
                .or_else(|| {
                    let (stem, ext) = path.rsplit_once('.')?;
                    ext.eq_ignore_ascii_case("png")
                        .then(|| self.mapped(self.hash(&format!("{stem}.dds"))))
                        .flatten()
                })
                .unwrap_or(0);
            entries.push((h, k));
            if *size != 0 {
                let stop = at
                    .checked_add(*size)
                    .filter(|s| *s <= end)
                    .ok_or_else(|| invalid("file extent outside new image"))?;
                events.push((at / BLOCK * BLOCK, k, 1i32));
                events.push((stop.saturating_add(BLOCK - 1) / BLOCK * BLOCK, k, -1));
            }
        }
        entries.sort_unstable_by_key(|e| e.0);
        if entries.windows(2).any(|p| p[0].0 == p[1].0) {
            return Err(invalid("two output paths have the same PlayGo hash"));
        }
        // The filesystem's own header and trailing metadata must be available at the initial
        // chunk, including a block they share with the first or last packed game file.
        let mut used = files.iter().filter(|(_, _, size)| *size != 0);
        if let Some((_, start, size)) = used.next() {
            let (first, last) = used.fold((*start, *start + *size), |(lo, hi), (_, at, len)| {
                (lo.min(*at), hi.max(*at + *len))
            });
            if first > 0 {
                events.push((0, 0, 1));
                events.push((first.div_ceil(BLOCK) * BLOCK, 0, -1));
            }
            if last < end {
                events.push((last / BLOCK * BLOCK, 0, 1));
                events.push((end, 0, -1));
            }
        }
        events.sort_unstable();
        let mut active = BTreeMap::<u16, i32>::new();
        let mut chunks = vec![Vec::<u32>::new(); self.chunks.len()];
        let mut extents = Vec::<(u64, u64)>::new();
        let mut previous_owners = Vec::<u16>::new();
        let mut pos = 0;
        let mut events = events.into_iter().peekable();
        while pos < end {
            while let Some(&(_, k, delta)) = events.peek().filter(|e| e.0 == pos) {
                *active.entry(k).or_default() += delta;
                if active[&k] == 0 {
                    active.remove(&k);
                }
                events.next();
            }
            let next = events.peek().map_or(end, |e| e.0.min(end));
            let owners: Vec<_> = if active.is_empty() {
                vec![0]
            } else {
                active.keys().copied().collect()
            };
            if owners == previous_owners {
                extents.last_mut().unwrap().1 += next - pos;
            } else {
                if extents.len() >= u16::MAX as usize {
                    return Err(invalid("new image exceeds 65535 PlayGo extents"));
                }
                for k in &owners {
                    chunks[*k as usize].push(extents.len() as u32);
                }
                extents.push((pos, next - pos));
                previous_owners = owners;
            }
            pos = next;
        }
        let mut tables = self.tables.clone();
        let mut list = Vec::new();
        tables[3].clear();
        for (row, owned) in tables[0].as_chunks_mut::<32>().0.iter_mut().zip(&chunks) {
            put32(row, 4, owned.len() as u32);
            put32(row, 0x18, list.len() as u32);
            for m in owned {
                list.extend(m.to_le_bytes());
            }
        }
        tables[1] = list;
        for &(start, size) in &extents {
            tables[3].extend(start.to_le_bytes());
            tables[3].extend(size.to_le_bytes());
        }
        let mut dat = self.header.to_vec();
        dat[0x40..0x40 + 36].copy_from_slice(content_id.as_bytes());
        put16(&mut dat, 0x20, extents.len() as u16);
        let dat = serialize(dat, &tables);
        let mut hashes = hash_table(&entries);
        put64(&mut hashes, 0x28, self.seed);
        put64(&mut hashes, 0x30, self.key);
        Ok(PlayGo {
            layout: Some(self.clone()),
            chunk_dat: dat,
            hash_table: hashes,
            ficm: ficm(&entries),
            chunks,
            mchunks: extents,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "UP0000-PPSA01234_00-TESTGAME00000000";
    #[test]
    fn seeded_file_map_rebuilds_shared_extents_and_keeps_scenarios() {
        let scenario=br#"{"scenarioCount":2,"scenarioDefaultId":1,"scenarioDefaultLanguage":"ru-RU","chunkDefaultLanguage":"ru-RU","chunkSupportedLanguages":["en-US","ru-RU"],"scenarios":[{"id":0,"type":"playmode","ru-RU":{"title":"A & B"}},{"id":1,"type":"playmode","ru-RU":{"title":"Second"}}]}"#;
        let (mut src, _) = SourceLayout::fallback(300, Some(scenario), "en-US", None).unwrap();
        let list = le32(&src.tables[4], 0x18) as usize;
        put16(&mut src.tables[5], list, 2);
        put16(&mut src.tables[5], list + 4, 0);
        put16(&mut src.tables[4], 0x14, 2);
        let dat = serialize(src.header.to_vec(), &src.tables);
        let (seed, key) = (1234, 5678);
        let paths = [("a.bin", 2), ("b.bin", 1), ("icon.dds", 299)];
        let mut hashes: Vec<_> = paths
            .into_iter()
            .map(|(p, id)| {
                (
                    flt::hash_with_seeds(p.to_ascii_uppercase().as_bytes(), seed, key),
                    id,
                )
            })
            .collect();
        hashes.sort_unstable();
        let mut ht = hash_table(&hashes);
        put64(&mut ht, 0x28, seed);
        put64(&mut ht, 0x30, key);
        let input =
            Arc::new(SourceLayout::parse(&dat, &ht, &ficm(&hashes), Some(scenario)).unwrap());
        let output = input
            .build(
                ID,
                &[
                    ("a.bin".into(), BLOCK, 10),
                    ("b.bin".into(), BLOCK + 10, 10),
                    ("icon.png".into(), 2 * BLOCK, BLOCK),
                ],
                4 * BLOCK,
            )
            .unwrap();
        assert!(output.chunks[1]
            .iter()
            .any(|m| output.chunks[2].contains(m)));
        assert_eq!(output.mchunks.iter().map(|m| m.1).sum::<u64>(), 4 * BLOCK);
        assert_eq!(output.chunk_size(299), BLOCK);
        let layout = SourceLayout::parse(
            &output.chunk_dat,
            &output.hash_table,
            &output.ficm,
            Some(scenario),
        )
        .unwrap();
        assert_eq!(layout.mapped(layout.hash("icon.png")), Some(299));
        assert_eq!(layout.mapped(layout.hash("a.bin")), Some(2));
        assert_eq!(layout.scenarios[0].initial, 2);
        assert_eq!(&layout.scenarios[0].ids[..3], &[2, 1, 0]);
        assert_eq!(layout.scenarios[0].name, "A & B");
        assert_eq!(layout.chunks[2].mask, language_bit(8));
        assert_eq!(layout.default_scenario, 1);
        assert_eq!(layout.default_language, 8);
        let mut bad = output.ficm;
        put16(&mut bad, 16, 300);
        assert!(
            SourceLayout::parse(&output.chunk_dat, &output.hash_table, &bad, Some(scenario))
                .is_err()
        );
    }
}
