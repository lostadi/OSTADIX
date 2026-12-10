//! Independently interpret the emitted AArch64 frame rows and PAC/AUT bytes.
//! This is the current owned FP/X30 frame profile, not a general DWARF unwinder.
use std::collections::BTreeMap;

const BTI_C: u32 = 0xd503245f;
const PACIASP: u32 = 0xd503233f;
const AUTIASP: u32 = 0xd50323bf;
const STP: u32 = 0xa9bf7bfd;
const MOV_FP: u32 = 0x910003fd;
const MOV_SP: u32 = 0x910003bf;
const LDP: u32 = 0xa8c17bfd;
const RET: u32 = 0xd65f03c0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    Undefined,
    Same,
    Offset(i64),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    cfa: Option<(u64, u64)>,
    fp: Rule,
    ra: Rule,
    signed: bool,
}
impl Default for Row {
    fn default() -> Self {
        Self {
            cfa: None,
            fp: Rule::Undefined,
            ra: Rule::Undefined,
            signed: false,
        }
    }
}
impl Row {
    fn entry(signed: bool) -> Self {
        Self {
            cfa: Some((31, 0)),
            fp: Rule::Same,
            ra: Rule::Same,
            signed,
        }
    }
    fn saved(register: u64, signed: bool) -> Self {
        Self {
            cfa: Some((register, 16)),
            fp: Rule::Offset(-16),
            ra: Rule::Offset(-8),
            signed,
        }
    }
}

#[derive(Debug)]
pub(super) struct Evidence {
    pub instruction_boundaries: usize,
    pub signing_offset: Option<usize>,
    pub authentication_offsets: Vec<usize>,
    pub return_offsets: Vec<usize>,
    pub ra_state_toggles: Vec<usize>,
}

struct Decoder<'a> {
    bytes: &'a [u8],
    cursor: usize,
}
impl Decoder<'_> {
    fn byte(&mut self) -> Result<u8, String> {
        let value = *self.bytes.get(self.cursor).ok_or("truncated AArch64 CFI")?;
        self.cursor += 1;
        Ok(value)
    }
    fn uleb(&mut self) -> Result<u64, String> {
        let mut value = 0;
        for shift in (0..=63).step_by(7) {
            let byte = self.byte()?;
            let payload = u64::from(byte & 127);
            if shift == 63 && payload > 1 {
                return Err("AArch64 CFI ULEB overflow".into());
            }
            value |= payload << shift;
            if byte & 128 == 0 {
                return Ok(value);
            }
        }
        Err("unterminated AArch64 CFI ULEB".into())
    }
    fn fixed(&mut self, n: usize) -> Result<u64, String> {
        let mut value = 0;
        for index in 0..n {
            value |= u64::from(self.byte()?) << (index * 8);
        }
        Ok(value)
    }
}

fn register(row: &mut Row, register: u64, rule: Rule) -> Result<(), String> {
    match register {
        29 => row.fp = rule,
        30 => row.ra = rule,
        // In particular, never mix RA_SIGN_STATE register rules with opcode 0x2d.
        _ => return Err("unsupported register rule in owned AArch64 frame".into()),
    }
    Ok(())
}

fn decode(
    bytes: &[u8],
    initial: Row,
    extent: usize,
    cie: bool,
) -> Result<(BTreeMap<usize, Row>, Vec<usize>), String> {
    let mut input = Decoder { bytes, cursor: 0 };
    let mut row = initial;
    let mut pc = 0usize;
    let mut stack = Vec::new();
    let mut rows = BTreeMap::from([(0, row)]);
    let mut toggles = Vec::new();
    while input.cursor < bytes.len() {
        let op = input.byte()?;
        let advance = match op {
            0x40..=0x7f => Some(u64::from(op & 63)),
            0x02 => Some(input.fixed(1)?),
            0x03 => Some(input.fixed(2)?),
            0x04 => Some(input.fixed(4)?),
            _ => None,
        };
        if let Some(amount) = advance {
            if cie {
                return Err("CIE changes code location".into());
            }
            pc = pc
                .checked_add(usize::try_from(amount).map_err(|_| "CFI advance overflow")?)
                .filter(|pc| *pc <= extent && *pc % 4 == 0)
                .ok_or("CFI advance outside aligned function")?;
            rows.insert(pc, row);
            continue;
        }
        match op {
            0 => {}
            0x80..=0xbf => {
                let factor = i64::try_from(input.uleb()?).map_err(|_| "CFI offset overflow")?;
                let offset = factor.checked_mul(-4).ok_or("CFI offset overflow")?;
                register(&mut row, u64::from(op & 63), Rule::Offset(offset))?;
            }
            0x08 => {
                let r = input.uleb()?;
                register(&mut row, r, Rule::Same)?;
            }
            0x0a => stack.push(row),
            0x0b => row = stack.pop().ok_or("CFI restore without remembered state")?,
            0x0c => {
                let register = input.uleb()?;
                let offset = input.uleb()?;
                row.cfa = Some((register, offset));
            }
            0x0d => {
                let register = input.uleb()?;
                row.cfa.as_mut().ok_or("CFI register before CFA")?.0 = register;
            }
            0x0e => {
                let offset = input.uleb()?;
                row.cfa.as_mut().ok_or("CFI offset before CFA")?.1 = offset;
            }
            0x2d => {
                if cie {
                    return Err("signed CIE initial state unsupported".into());
                }
                row.signed = !row.signed;
                toggles.push(pc);
            }
            _ => return Err(format!("unsupported owned AArch64 CFI opcode {op:#x}")),
        }
        rows.insert(pc, row);
    }
    if !stack.is_empty() {
        return Err("unbalanced remembered AArch64 CFI state".into());
    }
    Ok((rows, toggles))
}

pub(super) fn validate(
    cie: &[u8],
    fde: &[u8],
    code: &[u8],
    signed: bool,
    bti: bool,
) -> Result<Evidence, String> {
    if code.is_empty() || !code.len().is_multiple_of(4) {
        return Err("unaligned AArch64 function extent".into());
    }
    let (initial, _) = decode(cie, Row::default(), 0, true)?;
    let initial = initial[&0];
    if initial.cfa != Some((31, 0)) || initial.signed {
        return Err("unexpected AArch64 CIE initial state".into());
    }
    let (rows, toggles) = decode(fde, initial, code.len(), false)?;
    let words: Vec<u32> = code
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
        .collect();
    let mut expected = Vec::with_capacity(words.len());
    let mut index = 0;
    let require = |index: usize, word: u32| -> Result<(), String> {
        if words.get(index) != Some(&word) {
            Err(format!(
                "AArch64 frame instruction differs at {}",
                index * 4
            ))
        } else {
            Ok(())
        }
    };
    if bti {
        require(index, BTI_C)?;
        expected.push(Row::entry(false));
        index += 1;
    }
    let signing_offset = if signed {
        require(index, PACIASP)?;
        expected.push(Row::entry(false));
        index += 1;
        Some((index - 1) * 4)
    } else {
        None
    };
    require(index, STP)?;
    expected.push(Row::entry(signed));
    index += 1;
    require(index, MOV_FP)?;
    expected.push(Row::saved(31, signed));
    index += 1;
    let mut auth = Vec::new();
    let mut returns = Vec::new();
    while index < words.len() {
        if words[index] == MOV_SP {
            expected.push(Row::saved(29, signed));
            index += 1;
            require(index, LDP)?;
            expected.push(Row::saved(31, signed));
            index += 1;
            if signed {
                require(index, AUTIASP)?;
                auth.push(index * 4);
                expected.push(Row::entry(true));
                index += 1;
            }
            require(index, RET)?;
            returns.push(index * 4);
            expected.push(Row::entry(false));
            index += 1;
        } else {
            if matches!(words[index], PACIASP | AUTIASP | STP | MOV_FP | LDP | RET) {
                return Err(format!(
                    "unowned AArch64 frame/signing instruction at {}",
                    index * 4
                ));
            }
            expected.push(Row::saved(29, signed));
            index += 1;
        }
    }
    let mut expected_toggles = Vec::new();
    if let Some(offset) = signing_offset {
        expected_toggles.push(offset + 4);
    }
    expected_toggles.extend(auth.iter().map(|offset| offset + 4));
    if toggles != expected_toggles {
        return Err("AArch64 RA-state toggles differ from PAC/AUT boundaries".into());
    }
    for (index, expected) in expected.iter().enumerate() {
        let offset = index * 4;
        let actual = rows
            .range(..=offset)
            .next_back()
            .ok_or("missing CFI row")?
            .1;
        if actual != expected {
            return Err(format!("AArch64 CFI row differs from instruction/frame at {offset}: {actual:?} != {expected:?}"));
        }
    }
    Ok(Evidence {
        instruction_boundaries: expected.len(),
        signing_offset,
        authentication_offsets: auth,
        return_offsets: returns,
        ra_state_toggles: toggles,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let code = [
            BTI_C, PACIASP, STP, MOV_FP, 0xd503201f, MOV_SP, LDP, AUTIASP, RET, 0xd503201f, MOV_SP,
            LDP, AUTIASP, RET,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
        let cie = vec![0x0c, 31, 0];
        let fde = vec![
            0x0c, 31, 0, 0x08, 29, 0x08, 30, 0x48, 0x2d, 0x44, 0x0e, 16, 0x9d, 4, 0x9e, 2, 0x44,
            0x0d, 29, 0x44, 0x0a, 0x44, 0x0c, 31, 16, 0x44, 0x0e, 0, 0x08, 29, 0x08, 30, 0x44,
            0x2d, 0x44, 0x0b, 0x44, 0x0a, 0x44, 0x0c, 31, 16, 0x44, 0x0e, 0, 0x08, 29, 0x08, 30,
            0x44, 0x2d, 0x44, 0x0b,
        ];
        (cie, fde, code)
    }
    #[test]
    fn exact_multiple_return_cfi_restores_signed_frame_state() {
        let (cie, fde, code) = fixture();
        let e = validate(&cie, &fde, &code, true, true).unwrap();
        assert_eq!(e.ra_state_toggles, [8, 32, 52]);
        assert_eq!(e.authentication_offsets, [28, 48]);
        assert_eq!(e.return_offsets, [32, 52]);
        assert_eq!(e.signing_offset, Some(4));
        assert_eq!(e.instruction_boundaries, 14);
    }
    #[test]
    fn rejects_wrong_key_timing_sp_restore_and_return_opcode() {
        let (cie, fde, code) = fixture();
        for (offset, word) in [
            (4, 0xd503237f),
            (8, PACIASP),
            (24, 0xd503201f),
            (28, 0xd50323ff),
            (32, 0xd61f03c0),
        ] {
            let mut changed = code.clone();
            changed[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            assert!(
                validate(&cie, &fde, &changed, true, true).is_err(),
                "offset {offset}"
            );
        }
    }
    #[test]
    fn rejects_missing_shifted_or_extra_ra_state_and_frame_rules() {
        let (cie, fde, code) = fixture();
        for index in 0..fde.len() {
            if fde[index] == 0x2d {
                let mut changed = fde.clone();
                changed[index] = 0;
                assert!(validate(&cie, &changed, &code, true, true).is_err());
            }
        }
        let mut changed = fde.clone();
        changed[7] = 0x44;
        assert!(validate(&cie, &changed, &code, true, true).is_err());
        let mut changed = fde.clone();
        changed[14] = 2;
        assert!(validate(&cie, &changed, &code, true, true).is_err());
        let mut changed = fde;
        changed.extend([0x08, 34]);
        assert!(validate(&cie, &changed, &code, true, true).is_err());
    }
    #[test]
    fn rejects_unbalanced_out_of_range_and_truncated_cfi() {
        let (cie, fde, code) = fixture();
        for suffix in [
            vec![0x0a],
            vec![0x0b],
            vec![0x04, 255, 255, 255, 127],
            vec![0x0c, 0x80],
        ] {
            let mut changed = fde.clone();
            changed.extend(suffix);
            assert!(validate(&cie, &changed, &code, true, true).is_err());
        }
    }

    #[test]
    fn unsigned_and_pac_without_bti_keep_distinct_frame_contracts() {
        let (cie, mut fde, mut code) = fixture();
        code.drain(..4);
        fde[7] = 0x44;
        assert!(validate(&cie, &fde, &code, true, false).is_ok());
        assert!(validate(&cie, &fde, &code, true, true).is_err());
        let code: Vec<u8> = [STP, MOV_FP, 0xd503201f, MOV_SP, LDP, RET]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let fde = [
            0x0c, 31, 0, 0x08, 29, 0x08, 30, 0x44, 0x0e, 16, 0x9d, 4, 0x9e, 2, 0x44, 0x0d, 29,
            0x44, 0x0a, 0x44, 0x0c, 31, 16, 0x44, 0x0e, 0, 0x08, 29, 0x08, 30, 0x44, 0x0b,
        ];
        let result = validate(&cie, &fde, &code, false, false).unwrap();
        assert!(result.ra_state_toggles.is_empty());
        assert!(result.signing_offset.is_none());
        assert!(validate(&cie, &fde, &code, true, false).is_err());
    }
}
