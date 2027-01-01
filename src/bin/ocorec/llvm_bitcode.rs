//! Read the bitcode freshly serialized by the isolated, verified LLVM 22.1.6
//! worker. LLVM-C alone truncates 2^32 alignments and can misidentify debug
//! records. This reader audits those fields independently; it never loads a
//! library, parses assembly, or treats the audit as admission of a module.
//!
//! Record layout: rust-lang/llvm-project dcc3606807c989700e0ac1cac18c31741bcd40d9,
//! BitcodeWriter.cpp (writeModuleInfo, writeComdats, writeSyncScopeNames and
//! writeFunction). scripts/ocore_llvm_bitcode.py is the independent reference.
use serde::Serialize;
use std::collections::{HashMap, HashSet};

type Result<T> = std::result::Result<T, String>;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
}

#[derive(Clone, Copy)]
enum Op {
    Literal(u64),
    Fixed(usize),
    Vbr(usize),
    Array,
    Char6,
    Blob,
}

type Abbrev = Vec<Op>;
struct Record<'a> {
    code: u64,
    values: Vec<u64>,
    blob: Option<&'a [u8]>,
}

impl<'a> Bits<'a> {
    fn error(&self, message: impl std::fmt::Display) -> String {
        format!("{message} at bit {}", self.pos)
    }

    fn read(&mut self, width: usize) -> Result<u64> {
        if width > 64 || width > self.end - self.pos {
            return Err(self.error("truncated or invalid fixed-width field"));
        }
        let first = self.pos / 8;
        let shift = self.pos % 8;
        self.pos += width;
        // An unaligned 64-bit field can span nine bytes.
        let bytes = &self.data[first..self.pos.div_ceil(8)];
        let mut word = [0; 16];
        word[..bytes.len()].copy_from_slice(bytes);
        Ok(((u128::from_le_bytes(word) >> shift) & ((1u128 << width) - 1)) as u64)
    }

    fn vbr(&mut self, width: usize, value_bits: usize) -> Result<u64> {
        if !(2..=64).contains(&width) {
            return Err(self.error("invalid VBR width"));
        }
        let continuation = 1u64 << (width - 1);
        let (mut value, mut shift) = (0u64, 0usize);
        loop {
            let chunk = self.read(width)?;
            let payload = chunk & (continuation - 1);
            if shift >= value_bits || (payload as u128) >= (1u128 << (value_bits - shift)) {
                return Err(self.error("VBR integer overflow"));
            }
            value |= payload << shift;
            if chunk < continuation {
                return Ok(value);
            }
            shift += width - 1;
        }
    }

    fn align(&mut self) -> Result<()> {
        if self.read(self.pos.wrapping_neg() % 32)? != 0 {
            return Err(self.error("nonzero bitstream alignment padding"));
        }
        Ok(())
    }

    fn count(&self, n: usize, min_width: usize) -> Result<()> {
        if n > (self.end - self.pos) / min_width {
            return Err(self.error("element count exceeds enclosing block"));
        }
        Ok(())
    }

    fn abbreviation(&mut self) -> Result<Abbrev> {
        let n = self.vbr(5, 32)? as usize;
        if n == 0 {
            return Err(self.error("empty abbreviation"));
        }
        self.count(n, 4)?;
        let mut ops = Vec::new();
        for _ in 0..n {
            let op = if self.read(1)? != 0 {
                Op::Literal(self.vbr(8, 64)?)
            } else {
                match self.read(3)? {
                    kind @ (1 | 2) => {
                        let width = self.vbr(5, 64)?;
                        if width > 64 || (kind == 2 && width == 1) {
                            return Err(self.error("invalid abbreviation field width"));
                        }
                        if width == 0 {
                            Op::Literal(0)
                        } else if kind == 1 {
                            Op::Fixed(width as usize)
                        } else {
                            Op::Vbr(width as usize)
                        }
                    }
                    3 => Op::Array,
                    4 => Op::Char6,
                    5 => Op::Blob,
                    _ => return Err(self.error("invalid abbreviation encoding")),
                }
            };
            ops.push(op);
        }
        if matches!(ops[0], Op::Array | Op::Blob) {
            return Err(self.error("abbreviation record code is an array or blob"));
        }
        for (i, &op) in ops.iter().enumerate() {
            match op {
                Op::Array
                    if i + 2 != n
                        || !matches!(ops[i + 1], Op::Fixed(_) | Op::Vbr(_) | Op::Char6) =>
                {
                    return Err(self.error("invalid array abbreviation"))
                }
                Op::Blob if i + 1 != n => return Err(self.error("blob abbreviation is not last")),
                _ => {}
            }
        }
        Ok(ops)
    }

    fn field(&mut self, op: Op) -> Result<u64> {
        const CHAR6: &[u8; 64] =
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._";
        match op {
            Op::Literal(value) => Ok(value),
            Op::Fixed(width) => self.read(width),
            Op::Vbr(width) => self.vbr(width, 64),
            Op::Char6 => Ok(CHAR6[self.read(6)? as usize] as u64),
            _ => Err(self.error("invalid scalar abbreviation operand")),
        }
    }

    fn record(&mut self, abbrev: Option<&Abbrev>, keep: bool) -> Result<Record<'a>> {
        let mut values = Vec::new();
        let mut blob = None;
        let Some(ops) = abbrev else {
            let code = self.vbr(6, 32)?;
            let n = self.vbr(6, 32)? as usize;
            self.count(n, 6)?;
            for _ in 0..n {
                let v = self.vbr(6, 64)?;
                if keep {
                    values.push(v);
                }
            }
            return Ok(Record { code, values, blob });
        };
        let code = self.field(ops[0])?;
        if code > u32::MAX as u64 {
            return Err(self.error("record code overflow"));
        }
        for (i, &op) in ops.iter().enumerate().skip(1) {
            match op {
                Op::Array => {
                    let n = self.vbr(6, 32)? as usize;
                    // The abbreviation was checked to end in Array and one scalar.
                    let element = ops[i + 1];
                    let width = match element {
                        Op::Fixed(w) | Op::Vbr(w) => w,
                        _ => 6,
                    };
                    self.count(n, width)?;
                    if !keep && !matches!(element, Op::Vbr(_)) {
                        self.pos += n * width;
                    } else {
                        for _ in 0..n {
                            let v = self.field(element)?;
                            if keep {
                                values.push(v);
                            }
                        }
                    }
                    break;
                }
                Op::Blob => {
                    let n = self.vbr(6, 32)? as usize;
                    self.align()?;
                    self.count(n, 8)?;
                    blob = Some(&self.data[self.pos / 8..self.pos / 8 + n]);
                    self.pos += n * 8;
                    self.align()?;
                }
                _ => {
                    let v = self.field(op)?;
                    if keep {
                        values.push(v);
                    }
                }
            }
        }
        Ok(Record { code, values, blob })
    }
}

#[derive(Debug, Serialize)]
struct Comdat<'a> {
    name_offset: u64,
    name_length: u64,
    selection_encoding: u64,
    name: &'a str,
}

#[derive(Debug, Default, Serialize)]
pub(super) struct Audit<'a> {
    version: Option<u8>,
    module_count: usize,
    global_count: usize,
    function_count: usize,
    dso_local_count: usize,
    alias_count: usize,
    alias_contracts: Vec<serde_json::Value>,
    comdat_count: usize,
    comdat_contracts: Vec<Comdat<'a>>,
    global_comdat_ids: Vec<u64>,
    function_comdat_ids: Vec<u64>,
    section_names: Vec<String>,
    global_section_ids: Vec<u64>,
    triple: Option<String>,
    data_layout: Option<String>,
    global_alignments: Vec<u64>,
    function_alignments: Vec<u64>,
    function_debug_record_codes: Vec<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sync_scope_names: Option<Vec<Vec<u8>>>,
}

impl<'a> Audit<'a> {
    fn resolve_names(&mut self, bits: &Bits<'a>, strtab: Option<&'a [u8]>) -> Result<()> {
        let mut names = HashSet::new();
        for (index, group) in self.comdat_contracts.iter_mut().enumerate() {
            let index = index + 1;
            let table = strtab
                .ok_or_else(|| bits.error("COMDAT names require the pinned writer string table"))?;
            // The writer uses uint32_t. The record decoder has already
            // checked that width, even on 32-bit hosts.
            let bounds_error =
                || bits.error(format!("invalid COMDAT #{index} name string-table bounds"));
            let offset = usize::try_from(group.name_offset).map_err(|_| bounds_error())?;
            let length = usize::try_from(group.name_length).map_err(|_| bounds_error())?;
            if length == 0 || offset > table.len() || length > table.len() - offset {
                return Err(bounds_error());
            }
            let bytes = &table[offset..offset + length];
            if bytes.contains(&0) {
                return Err(bits.error(format!("embedded NUL in COMDAT #{index} name")));
            }
            group.name = std::str::from_utf8(bytes)
                .map_err(|_| bits.error(format!("invalid UTF-8 in COMDAT #{index} name")))?;
            if !names.insert(group.name) {
                return Err(bits.error("duplicate COMDAT name in fresh writer inventory"));
            }
        }
        Ok(())
    }

    fn alias(&mut self, bits: &Bits, v: &[u64]) -> Result<()> {
        // Writer encodings differ from LLVM-C enums. Keep all thirteen
        // values for the importer's ordered comparison against live aliases.
        const KEYS: [&str; 13] = [
            "name_offset",
            "name_length",
            "value_type",
            "address_space",
            "aliasee",
            "linkage_encoding",
            "visibility",
            "dll_storage_class",
            "thread_local_mode",
            "unnamed_address",
            "dso_local",
            "partition_offset",
            "partition_length",
        ];
        if v.len() != 13 {
            return Err(bits.error(format!(
                "unexpected ALIAS record layout ({} fields)",
                v.len()
            )));
        }
        let n = self.alias_count + 1;
        for i in [2, 4] {
            if v[i] > u32::MAX as u64 {
                return Err(bits.error(format!("invalid alias #{n} {} ID", KEYS[i])));
            }
        }
        if v[3] > u32::MAX as u64 {
            return Err(bits.error(format!("invalid alias #{n} address space")));
        }
        if v[3] != 0 {
            return Err(bits.error(format!("unsupported alias #{n} address space")));
        }
        if !matches!(v[5], 0 | 3 | 9 | 12 | 16 | 17 | 18 | 19) {
            return Err(bits.error(format!("invalid alias #{n} linkage encoding")));
        }
        for (i, max) in [(6, 2), (7, 2), (8, 4), (9, 2), (10, 1)] {
            if v[i] > max {
                return Err(bits.error(format!("invalid alias #{n} {}", KEYS[i])));
            }
        }
        for i in [7, 8, 12] {
            // Only the strong hidden initial-exec form can reach the
            // importer's dedicated TLS storage and ownership checks.
            if i == 8 && v[8] == 3 && v[5] == 0 && v[6] == 1 && v[9] == 0 && v[10] == 1 {
                continue;
            }
            if v[i] != 0 {
                return Err(bits.error(format!("unsupported alias #{n} {}", KEYS[i])));
            }
        }
        self.alias_contracts.push(serde_json::Value::Object(
            KEYS.iter()
                .zip(v)
                .map(|(key, &value)| (key.to_string(), value.into()))
                .collect(),
        ));
        self.alias_count = n;
        self.dso_local_count += v[10] as usize;
        Ok(())
    }

    fn module_record(&mut self, bits: &Bits, record: Record) -> Result<()> {
        let Record {
            code,
            values: v,
            blob,
        } = record;
        if !matches!(code, 1 | 2 | 3 | 5 | 7 | 8 | 9 | 12 | 14) {
            return Ok(());
        }
        if blob.is_some() {
            return Err(bits.error("unexpected blob in audited module record"));
        }
        match code {
            1 => {
                if self.version.is_some() || v != [2] {
                    return Err(bits.error("expected one LLVM module version 2 record"));
                }
                self.version = Some(2);
                return Ok(());
            }
            2 | 3 => {
                let (key, dest) = if code == 2 {
                    ("triple", &mut self.triple)
                } else {
                    ("data_layout", &mut self.data_layout)
                };
                if dest.is_some() {
                    return Err(bits.error(format!("duplicate module {key} record")));
                }
                if v.iter().any(|&c| !(1..128).contains(&c)) {
                    return Err(bits.error(format!("non-ASCII or embedded NUL in module {key}")));
                }
                *dest = Some(v.iter().map(|&c| c as u8 as char).collect());
                return Ok(());
            }
            _ if self.version != Some(2) => {
                return Err(
                    bits.error("global/function/alias/COMDAT record precedes module version")
                )
            }
            5 => {
                // LLVMGetSection only exposes a NUL-terminated string. Keep
                // the complete name once and retain each one-based reference.
                if v.is_empty() || v.iter().any(|&c| !(1..128).contains(&c)) {
                    return Err(bits.error("empty, non-ASCII or embedded NUL in section name"));
                }
                self.section_names
                    .push(v.iter().map(|&c| c as u8 as char).collect());
                return Ok(());
            }
            12 => {
                if v.len() != 3 {
                    return Err(bits.error(format!(
                        "unexpected COMDAT record layout ({} fields)",
                        v.len()
                    )));
                }
                if v.iter().any(|&x| x > u32::MAX as u64) {
                    return Err(bits.error("invalid COMDAT record unsigned field"));
                }
                if !(1..=5).contains(&v[2]) {
                    return Err(bits.error("invalid COMDAT selection encoding"));
                }
                if !matches!(v[2], 1 | 4) {
                    return Err(bits.error(format!(
                        "unsupported ELF COMDAT selection encoding {}",
                        v[2]
                    )));
                }
                self.comdat_contracts.push(Comdat {
                    name_offset: v[0],
                    name_length: v[1],
                    selection_encoding: v[2],
                    name: "",
                });
                self.comdat_count += 1;
                return Ok(());
            }
            9 => {
                return Err(bits.error(
                    "deprecated ALIAS_OLD record is not emitted by the pinned fresh writer",
                ))
            }
            14 => return self.alias(bits, &v),
            _ => {}
        }
        let (kind, count, alignments, ids, encoded, id, dso) = if code == 7 {
            if !matches!(v.len(), 8 | 20) {
                return Err(bits.error(format!(
                    "unexpected GLOBALVAR record layout ({} fields)",
                    v.len()
                )));
            }
            if v[7] > self.section_names.len() as u64 {
                return Err(bits.error("invalid GLOBALVAR section ID"));
            }
            self.global_section_ids.push(v[7]);
            (
                "global",
                &mut self.global_count,
                &mut self.global_alignments,
                &mut self.global_comdat_ids,
                v[6],
                v.get(13).copied().unwrap_or(0),
                v.get(15).copied().unwrap_or(0),
            )
        } else {
            if v.len() != 21 {
                return Err(bits.error(format!(
                    "unexpected FUNCTION record layout ({} fields)",
                    v.len()
                )));
            }
            (
                "function",
                &mut self.function_count,
                &mut self.function_alignments,
                &mut self.function_comdat_ids,
                v[7],
                v[14],
                v[17],
            )
        };
        *count += 1;
        if encoded > 33 {
            return Err(bits.error(format!(
                "invalid {kind} #{count} alignment encoding {encoded}; expected 0..33"
            )));
        }
        alignments.push(if encoded == 0 {
            0
        } else {
            1u64 << (encoded - 1)
        });
        if id > u32::MAX as u64 || id > self.comdat_count as u64 {
            return Err(bits.error(format!("invalid {kind} #{count} COMDAT ID")));
        }
        ids.push(id);
        if code == 7 && v.len() == 20 {
            for (field, label) in [
                (14, "global attributes"),
                (17, "global partition"),
                (18, "global sanitizer metadata"),
                (19, "global code model"),
            ] {
                if v[field] != 0 {
                    return Err(bits.error(format!("unsupported {label} on global #{count}")));
                }
            }
        } else if code == 8 && v[20] != 0 {
            return Err(bits.error(format!(
                "unsupported function partition on function #{count}"
            )));
        }
        if dso > 1 {
            return Err(bits.error("invalid dso_local flag"));
        }
        self.dso_local_count += dso as usize;
        Ok(())
    }
}

// Inherited abbreviations are append-only. Snapshot just the prefix length on
// entry, so deeply nested frames never clone a shared table or recurse.
#[derive(Default)]
struct Frame {
    id: Option<u64>,
    width: usize,
    end: usize,
    inherited_count: usize,
    local: Vec<Abbrev>,
    setbid: Option<u64>,
}

pub(super) fn audit(data: &[u8]) -> Result<Audit<'_>> {
    if !data.len().is_multiple_of(4) || !data.starts_with(b"BC\xc0\xde") {
        return Err("expected aligned raw LLVM bitcode magic".into());
    }
    let mut bits = Bits {
        data,
        pos: 32,
        end: data.len().checked_mul(8).ok_or("bitcode size overflow")?,
    };
    let mut out = Audit::default();
    let mut inherited: HashMap<u64, Vec<Abbrev>> = HashMap::new();
    let mut strtab_seen = false;
    let mut strtab = None;
    let mut frames = vec![Frame {
        width: 2,
        end: bits.end,
        ..Frame::default()
    }];
    while let Some(frame) = frames.last_mut() {
        bits.end = frame.end;
        if bits.pos == bits.end {
            if frame.id.is_some() {
                return Err(bits.error("missing END_BLOCK"));
            }
            break;
        }
        let abbrev_id = bits.read(frame.width)?;
        match abbrev_id {
            0 => {
                if frame.id.is_none() {
                    return Err(bits.error("unexpected top-level END_BLOCK"));
                }
                if frame.id == Some(26)
                    && out
                        .sync_scope_names
                        .as_ref()
                        .is_none_or(|names| names.len() < 2)
                {
                    return Err(bits.error(
                        "fresh writer synchronization scope inventory misses builtin names",
                    ));
                }
                bits.align()?;
                if bits.pos != bits.end {
                    return Err(bits.error("END_BLOCK disagrees with declared block length"));
                }
                frames.pop();
            }
            1 => {
                let id = bits.vbr(8, 32)?;
                let width = bits.vbr(4, 32)? as usize;
                if !(2..=32).contains(&width) {
                    return Err(bits.error("invalid subblock code width"));
                }
                bits.align()?;
                let words = bits.read(32)? as usize;
                if words == 0 || words > (bits.end - bits.pos) / 32 {
                    return Err(bits.error("subblock exceeds enclosing block"));
                }
                if id == 8 {
                    if frame.id.is_some() || out.module_count != 0 {
                        return Err(bits.error("expected exactly one top-level MODULE block"));
                    }
                    out.module_count += 1;
                }
                if frame.id == Some(23) {
                    return Err(bits.error("unexpected subblock in writer string table"));
                }
                if frame.id == Some(26) {
                    return Err(bits.error("unexpected subblock in synchronization scope names"));
                }
                match id {
                    23 => {
                        if frame.id.is_some() || strtab_seen {
                            return Err(bits.error("expected one top-level writer string table"));
                        }
                        strtab_seen = true;
                    }
                    26 => {
                        if frame.id != Some(8) || out.version != Some(2) {
                            return Err(bits.error(
                                "expected synchronization scope names directly in module version 2",
                            ));
                        }
                        if out.sync_scope_names.is_some() {
                            return Err(bits.error("duplicate synchronization scope names block"));
                        }
                        out.sync_scope_names = Some(Vec::new());
                    }
                    12 => {
                        if frame.id != Some(8) || out.version != Some(2) {
                            return Err(
                                bits.error("expected FUNCTION block directly in module version 2")
                            );
                        }
                        out.function_debug_record_codes.push(Vec::new());
                    }
                    _ => {}
                }
                frames.push(Frame {
                    id: Some(id),
                    width,
                    end: bits.pos + words * 32,
                    inherited_count: inherited.get(&id).map_or(0, Vec::len),
                    ..Frame::default()
                });
            }
            2 => {
                let abbrev = bits.abbreviation()?;
                if frame.id == Some(0) {
                    let id = frame
                        .setbid
                        .ok_or_else(|| bits.error("BLOCKINFO abbreviation precedes SETBID"))?;
                    inherited.entry(id).or_default().push(abbrev);
                } else {
                    frame.local.push(abbrev);
                }
            }
            _ => {
                let id = frame
                    .id
                    .ok_or_else(|| bits.error("unexpected top-level record"))?;
                let abbrev = if abbrev_id == 3 {
                    None
                } else {
                    let i = (abbrev_id - 4) as usize;
                    let entry = if i < frame.inherited_count {
                        inherited.get(&id).and_then(|table| table.get(i))
                    } else {
                        frame.local.get(i - frame.inherited_count)
                    };
                    Some(entry.ok_or_else(|| bits.error("undefined abbreviation"))?)
                };
                let record = bits.record(abbrev, matches!(id, 0 | 8 | 23 | 26))?;
                let code = record.code;
                match id {
                    0 if code == 1 => {
                        if record.blob.is_some()
                            || record.values.len() != 1
                            || record.values[0] > u32::MAX as u64
                        {
                            return Err(bits.error("invalid BLOCKINFO SETBID record"));
                        }
                        frame.setbid = Some(record.values[0]);
                    }
                    8 => out.module_record(&bits, record)?,
                    23 => {
                        if code != 1
                            || !record.values.is_empty()
                            || record.blob.is_none()
                            || strtab.is_some()
                        {
                            return Err(bits.error("expected one writer string-table blob record"));
                        }
                        strtab = record.blob;
                    }
                    26 => {
                        if code != 1 || record.blob.is_some() {
                            return Err(
                                bits.error("expected one synchronization scope name record")
                            );
                        }
                        // LLVM serializes promoted chars, including sign-extended high bytes.
                        let raw: Vec<u8> = record.values.iter().map(|&x| x as u8).collect();
                        let names = out
                            .sync_scope_names
                            .as_mut()
                            .ok_or_else(|| bits.error("missing sync scope block"))?;
                        if (names.is_empty() && raw != b"singlethread")
                            || (names.len() == 1 && !raw.is_empty())
                        {
                            return Err(bits.error(
                                "fresh writer synchronization scope builtin ID/name mismatch",
                            ));
                        }
                        names.push(raw);
                    }
                    12 => match code {
                        1..=60 => {}
                        61..=65 => {
                            if record.blob.is_some() {
                                return Err(bits.error("unexpected blob in function debug record"));
                            }
                            out.function_debug_record_codes
                                .last_mut()
                                .ok_or_else(|| bits.error("missing function block"))?
                                .push(code as u8);
                        }
                        66 => return Err(bits.error(
                            "unsupported DEBUG_RECORD_DECLARE_VALUE; LLVM C API kind is ambiguous",
                        )),
                        _ => {
                            return Err(
                                bits.error(format!("unknown pinned FUNCTION record code {code}"))
                            )
                        }
                    },
                    _ => {}
                }
            }
        }
    }
    if out.module_count != 1 || out.version != Some(2) {
        return Err("expected exactly one complete LLVM module version 2".into());
    }
    if strtab_seen && strtab.is_none() {
        return Err("missing writer string-table blob record".into());
    }
    out.resolve_names(&bits, strtab)?;
    Ok(out)
}

// Only the small bootstrap travels as argv. The first frame on stdin is the
// full embedded importer. Its audit callback then sends freshly serialized
// bytes on stdout (u64 length, big-endian) and reads one JSON response line
// on stdin. Diagnostics stay on stderr. No user path enters Python source.
pub(super) const BOOTSTRAP: &str = r#"
import json, os, sys

# Reserve the original stdout pipe for binary frames. Redirect incidental
# prints, argparse usage and native-library output to diagnostics.
_reqs = os.fdopen(os.dup(1), "wb")
os.dup2(2, 1)

class BitcodeFailure(Exception):
    pass

def audit_bitcode(data):
    _reqs.write(len(data).to_bytes(8, "big"))
    _reqs.write(data)
    _reqs.flush()
    response = sys.stdin.buffer.readline()
    if not response:
        raise BitcodeFailure("native bitcode audit channel closed")
    result = json.loads(response)
    if "error" in result:
        raise BitcodeFailure(result["error"])
    if "sync_scope_names" in result:
        result["sync_scope_names"] = list(map(bytes, result["sync_scope_names"]))
    return result

__file__ = "<stdin>"
_size = int.from_bytes(sys.stdin.buffer.read(8), "big")
_source = sys.stdin.buffer.read(_size)
if len(_source) != _size:
    raise EOFError("truncated embedded LLVM import worker")
exec(compile(_source, __file__, "exec"))
"#;

pub(super) fn serve(
    mut requests: impl std::io::Read,
    replies: impl std::io::Write,
) -> std::io::Result<usize> {
    use std::io::{BufWriter, Error, ErrorKind, Read, Write};
    let mut replies = BufWriter::new(replies);
    let mut completed = 0;
    loop {
        let mut header = [0u8; 8];
        if requests.read(&mut header[..1])? == 0 {
            return Ok(completed);
        }
        requests.read_exact(&mut header[1..])?;
        // The original module and, at most, one normalized module.
        if completed >= 2 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "unexpected extra LLVM bitcode audit",
            ));
        }
        let size = u64::from_be_bytes(header);
        // Never allocate directly from a length supplied by the child.
        let mut bytes = Vec::new();
        requests.by_ref().take(size).read_to_end(&mut bytes)?;
        if bytes.len() as u64 != size {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                "truncated LLVM bitcode audit",
            ));
        }
        match audit(&bytes) {
            Ok(value) => {
                serde_json::to_writer(&mut replies, &value)?;
                completed += 1;
            }
            Err(error) => {
                serde_json::to_writer(&mut replies, &serde_json::json!({"error":error}))?;
                replies.write_all(b"\n")?;
                replies.flush()?;
                return Ok(0);
            }
        }
        replies.write_all(b"\n")?;
        replies.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "4243c0de210c0000010000000b020100";
    const WIDE: &str = "4243c0de210c0000030000000b0261070204800000610000";
    const BAD_ALIGNMENT: &str = "4243c0de210c0000030000000b0261070204800000620000";

    #[test]
    fn native_reader_retains_wide_alignments_and_rejects_bad_encodings() {
        let bytes = hex::decode(WIDE).unwrap();
        let result = audit(&bytes).unwrap();
        assert_eq!(result.global_alignments, [1u64 << 32]);
        for n in 0..bytes.len() {
            assert!(audit(&bytes[..n]).is_err(), "accepted {n}-byte prefix");
        }
        let bad = hex::decode(BAD_ALIGNMENT).unwrap();
        assert!(audit(&bad)
            .unwrap_err()
            .contains("invalid global #1 alignment encoding 34"));
    }

    fn frame(hex_bytes: &str) -> Vec<u8> {
        let bytes = hex::decode(hex_bytes).unwrap();
        let mut frame = (bytes.len() as u64).to_be_bytes().to_vec();
        frame.extend_from_slice(&bytes);
        frame
    }

    #[test]
    fn framed_audits_cover_normalization_and_fail_closed() {
        let mut pair = frame(EMPTY);
        pair.extend(frame(WIDE));
        let mut response = Vec::new();
        assert_eq!(serve(&pair[..], &mut response).unwrap(), 2);
        let replies: Vec<_> = serde_json::Deserializer::from_slice(&response)
            .into_iter::<serde_json::Value>()
            .map(|row| row.unwrap())
            .collect();
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0]["global_count"], 0);
        assert_eq!(replies[1]["global_alignments"][0], 1u64 << 32);
        for n in 1..pair.len() {
            if n != frame(EMPTY).len() {
                assert!(serve(&pair[..n], std::io::sink()).is_err());
            }
        }
        pair.extend(frame(EMPTY));
        assert!(serve(&pair[..], std::io::sink()).is_err());
        let mut failed = frame(EMPTY);
        failed.extend(frame(BAD_ALIGNMENT));
        response.clear();
        assert_eq!(serve(&failed[..], &mut response).unwrap(), 0);
        assert!(String::from_utf8(response)
            .unwrap()
            .contains("invalid global #1 alignment encoding 34"));
    }

    #[test]
    fn native_reader_matches_reference_inventories_and_exact_failures() {
        // Reuse the independent suite as a fixture producer. Its assertions
        // still run against the original reader. Its pinned LLVM tests provide
        // additional real writer output wherever the matching ELF is available.
        let output = std::process::Command::new("python3")
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "-I",
                "-c",
                r#"
import importlib.util, json, os, sys, unittest
sys.path.insert(0, os.getcwd())
spec = importlib.util.spec_from_file_location("fixtures", "tests/test_ocore_llvm_bitcode.py")
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
reference = fixtures.audit_bitcode
def capture(data):
    if not isinstance(data, bytes):
        return reference(data)  # Rust accepts only byte slices.
    try:
        result = reference(data)
    except fixtures.BitcodeFailure as error:
        print(json.dumps([data.hex(), {"error": str(error)}]))
        raise
    print(json.dumps([data.hex(), result], default=list))
    return result
fixtures.audit_bitcode = capture
suite = unittest.defaultTestLoader.loadTestsFromModule(fixtures)
if not unittest.TextTestRunner().run(suite).wasSuccessful():
    raise SystemExit(1)
# Exercise every single-bit mutation of a representative standalone module.
original = fixtures._module([fixtures._global()], [fixtures._function()])
for bit in range(8 * len(original)):
    changed = bytearray(original)
    changed[bit // 8] ^= 1 << (bit % 8)
    try:
        capture(bytes(changed))
    except fixtures.BitcodeFailure:
        pass
"#,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut accepted = 0;
        let mut rejected = 0;
        for line in String::from_utf8(output.stdout).unwrap().lines() {
            let (source, expected): (String, serde_json::Value) =
                serde_json::from_str(line).unwrap();
            let data = hex::decode(&source).unwrap();
            let actual = match audit(&data) {
                Ok(value) => {
                    accepted += 1;
                    serde_json::to_value(value).unwrap()
                }
                Err(error) => {
                    rejected += 1;
                    serde_json::json!({"error":error})
                }
            };
            assert_eq!(actual, expected, "input {source}");
        }
        eprintln!("LLVM bitcode differential: {accepted} accepted, {rejected} rejected");
        assert!(accepted > 10 && rejected > 100);
    }
}
