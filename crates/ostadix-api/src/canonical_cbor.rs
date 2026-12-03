//! Deterministic CBOR over Ostadix's JSON-compatible data model.
//!
//! This module owns the byte-level canonicalization previously embedded in
//! `wire`.  The wire framing layer and information records deliberately share
//! it so there is one canonical encoder rather than two drifting projections.

use anyhow::{anyhow, bail, Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

const REGISTRY_KEY_ID_DOMAIN_V1: &[u8] = b"OSTADIX/REGISTRY-ED25519-KEY/V1\0";

/// Stable Ostadix Ed25519 public-key identity used by the registry and every
/// protocol that binds one of its key IDs.
pub fn registry_public_key_id(public_key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REGISTRY_KEY_ID_DOMAIN_V1);
    hasher.update(public_key);
    hasher.finalize().into()
}

pub(crate) fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let value = serde_json::to_value(message).context("failed to lower message to wire value")?;
    let mut out = Vec::new();
    encode_value(&value, &mut out)?;
    Ok(out)
}

/// Return the exact byte length of the canonical encoding without allocating
/// the encoded payload. This retains the same serde lowering and numeric
/// validation as [`encode`], while quota checks avoid materializing bytes that
/// would immediately be discarded.
pub(crate) fn encoded_len<T: Serialize>(message: &T) -> Result<usize> {
    let value = serde_json::to_value(message).context("failed to lower message to wire value")?;
    encoded_value_len(&value)
}

/// [`encode`], refusing a message that nests deeper than `max_depth` as
/// [`decode_bounded`] counts it, so that what is written can be read back
/// under the same bound. The refusal is made before the message is lowered
/// to a wire value, because that lowering descends once per level with no
/// bound of its own.
pub(crate) fn encode_within_depth<T: Serialize>(message: &T, max_depth: usize) -> Result<Vec<u8>> {
    require_message_depth(message, max_depth)?;
    let value = serde_json::to_value(message).context("failed to lower message to wire value")?;
    // The probe and the lowering agree for a `Serialize` that is a function
    // of its value. This second check decides for one that is not.
    require_depth(&value, max_depth)?;
    let mut out = Vec::new();
    encode_value(&value, &mut out)?;
    Ok(out)
}

/// [`encoded_len`] with the depth refusal of [`encode_within_depth`].
pub(crate) fn encoded_len_within_depth<T: Serialize>(
    message: &T,
    max_depth: usize,
) -> Result<usize> {
    require_message_depth(message, max_depth)?;
    let value = serde_json::to_value(message).context("failed to lower message to wire value")?;
    require_depth(&value, max_depth)?;
    encoded_value_len(&value)
}

/// Refuse `message` when its wire value would nest deeper than `max_depth`,
/// without building that value. Serializing into [`DepthProbe`] visits the
/// message as the lowering would and stops one level past the bound. For a
/// message whose `Serialize` opens an array or object at every step of its
/// recursion, as the derived implementations of the hosted messages do, the
/// stack this uses does not grow with the message. It does grow for a type
/// that recurses without opening one, or that serde buffers before
/// serializing (a struct or tuple variant inside an internally tagged
/// newtype variant, or under `flatten`); no hosted message has that shape.
fn require_message_depth<T: Serialize + ?Sized>(message: &T, max_depth: usize) -> Result<()> {
    match message.serialize(DepthProbe {
        depth: 0,
        max_depth,
    }) {
        Ok(()) => Ok(()),
        Err(DepthProbeError::Exceeded) => {
            bail!("canonical payload nesting depth exceeds bounded maximum {max_depth}")
        }
        Err(DepthProbeError::Lowering(reason)) => {
            bail!("failed to lower message to wire value: {reason}")
        }
    }
}

/// Depth is counted as the bounded decoder counts it: the root is at depth 0
/// and every array element, map key and map value is one deeper than its
/// container. The walk stops descending as soon as the bound is passed.
fn require_depth(value: &Value, max_depth: usize) -> Result<()> {
    fn exceeds(value: &Value, depth: usize, max_depth: usize) -> bool {
        depth > max_depth
            || match value {
                Value::Array(items) => items.iter().any(|item| exceeds(item, depth + 1, max_depth)),
                Value::Object(map) => map.values().any(|item| exceeds(item, depth + 1, max_depth)),
                _ => false,
            }
    }
    if exceeds(value, 0, max_depth) {
        bail!("canonical payload nesting depth exceeds bounded maximum {max_depth}");
    }
    Ok(())
}

/// A serializer that produces nothing and only follows how deep the wire
/// value of a message would nest. It mirrors the lowering to the JSON data
/// model: a sequence, tuple or byte string is an array; a map or struct is an
/// object; an enum variant that carries data is an object around that data;
/// an option and a newtype struct are their content. `depth` is where the
/// value being serialized sits, counted as [`require_depth`] counts it.
struct DepthProbe {
    depth: usize,
    max_depth: usize,
}

#[derive(Debug)]
enum DepthProbeError {
    Exceeded,
    Lowering(String),
}

impl std::fmt::Display for DepthProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exceeded => f.write_str("nesting depth exceeded"),
            Self::Lowering(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for DepthProbeError {}

impl serde::ser::Error for DepthProbeError {
    fn custom<T: std::fmt::Display>(message: T) -> Self {
        Self::Lowering(message.to_string())
    }
}

/// The inside of an array or object whose elements sit at `depth`.
struct DepthProbeInside {
    depth: usize,
    max_depth: usize,
}

impl DepthProbe {
    /// Open an array or object at this value's depth plus `wrappers`.
    fn inside(self, wrappers: usize) -> Result<DepthProbeInside, DepthProbeError> {
        let container = self.depth + wrappers;
        if container > self.max_depth {
            return Err(DepthProbeError::Exceeded);
        }
        Ok(DepthProbeInside {
            depth: container + 1,
            max_depth: self.max_depth,
        })
    }
}

impl DepthProbeInside {
    fn element<T: Serialize + ?Sized>(&self, value: &T) -> Result<(), DepthProbeError> {
        if self.depth > self.max_depth {
            return Err(DepthProbeError::Exceeded);
        }
        value.serialize(DepthProbe {
            depth: self.depth,
            max_depth: self.max_depth,
        })
    }

    /// A key is a leaf at the elements' depth.
    fn key(&self) -> Result<(), DepthProbeError> {
        if self.depth > self.max_depth {
            return Err(DepthProbeError::Exceeded);
        }
        Ok(())
    }
}

impl serde::Serializer for DepthProbe {
    type Ok = ();
    type Error = DepthProbeError;
    type SerializeSeq = DepthProbeInside;
    type SerializeTuple = DepthProbeInside;
    type SerializeTupleStruct = DepthProbeInside;
    type SerializeTupleVariant = DepthProbeInside;
    type SerializeMap = DepthProbeInside;
    type SerializeStruct = DepthProbeInside;
    type SerializeStructVariant = DepthProbeInside;

    fn serialize_bool(self, _: bool) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_i8(self, _: i8) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_i16(self, _: i16) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_i32(self, _: i32) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_i64(self, _: i64) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_i128(self, _: i128) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_u8(self, _: u8) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_u16(self, _: u16) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_u32(self, _: u32) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_u64(self, _: u64) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_u128(self, _: u128) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_f32(self, _: f32) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_f64(self, _: f64) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_char(self, _: char) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_str(self, _: &str) -> Result<(), DepthProbeError> {
        Ok(())
    }
    /// A byte string lowers to an array of numbers.
    fn serialize_bytes(self, bytes: &[u8]) -> Result<(), DepthProbeError> {
        let inside = self.inside(0)?;
        if bytes.is_empty() {
            Ok(())
        } else {
            inside.key()
        }
    }
    fn serialize_none(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), DepthProbeError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), DepthProbeError> {
        Ok(())
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        value.serialize(self)
    }
    /// `{"variant": value}`.
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        self.inside(0)?.element(value)
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(0)
    }
    fn serialize_tuple(self, _: usize) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(0)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(0)
    }
    /// `{"variant": [..]}`: the array is one level inside the object.
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(1)
    }
    fn serialize_map(self, _: Option<usize>) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(0)
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(0)
    }
    /// `{"variant": {..}}`: the inner object is one level inside the outer.
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<DepthProbeInside, DepthProbeError> {
        self.inside(1)
    }
}

impl serde::ser::SerializeSeq for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_element<T: Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeTuple for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_element<T: Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeTupleStruct for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeTupleVariant for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeMap for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, _: &T) -> Result<(), DepthProbeError> {
        self.key()
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeStruct for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _: &'static str,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

impl serde::ser::SerializeStructVariant for DepthProbeInside {
    type Ok = ();
    type Error = DepthProbeError;
    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _: &'static str,
        value: &T,
    ) -> Result<(), DepthProbeError> {
        self.element(value)
    }
    fn end(self) -> Result<(), DepthProbeError> {
        Ok(())
    }
}

pub(crate) fn decode<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    let mut decoder = CborDecoder::new(payload);
    let value = decoder.decode_value()?;
    decoder.finish()?;
    serde_json::from_value(value).context("failed to lift wire value into message")
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DecodeLimits {
    pub max_bytes: usize,
    pub max_items: usize,
    pub max_depth: usize,
}

pub(crate) fn decode_bounded<T: DeserializeOwned>(
    payload: &[u8],
    limits: DecodeLimits,
) -> Result<T> {
    if payload.len() > limits.max_bytes {
        bail!(
            "canonical payload has {} bytes; bounded maximum is {}",
            payload.len(),
            limits.max_bytes
        );
    }
    let mut decoder = CborDecoder::new_bounded(payload, limits);
    let value = decoder.decode_value()?;
    decoder.finish()?;
    serde_json::from_value(value).context("failed to lift wire value into message")
}

/// Builds the domain-separated preimage used by canonical signed records.
///
/// The byte formula is exactly `domain || u64_be(body.len()) || body`.
pub(crate) fn signing_preimage(domain: &[u8], body: &[u8]) -> Result<Vec<u8>> {
    let body_len = u64::try_from(body.len()).context("canonical signing body is too large")?;
    let capacity = domain
        .len()
        .checked_add(8)
        .and_then(|size| size.checked_add(body.len()))
        .context("canonical signing preimage is too large")?;
    let mut preimage = Vec::with_capacity(capacity);
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(&body_len.to_be_bytes());
    preimage.extend_from_slice(body);
    Ok(preimage)
}

fn encode_value(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(number) => encode_number(number, out)?,
        Value::String(text) => encode_text(text, out)?,
        Value::Array(items) => {
            encode_type_len(4, items.len() as u64, out);
            for item in items {
                encode_value(item, out)?;
            }
        }
        Value::Object(map) => {
            let mut entries = map
                .iter()
                .map(|(key, value)| {
                    let mut encoded_key = Vec::new();
                    encode_text(key, &mut encoded_key)?;
                    Ok((encoded_key, value))
                })
                .collect::<Result<Vec<_>>>()?;
            entries.sort_by(|(left, _), (right, _)| {
                left.len().cmp(&right.len()).then_with(|| left.cmp(right))
            });

            encode_type_len(5, entries.len() as u64, out);
            for (key, value) in entries {
                out.extend_from_slice(&key);
                encode_value(value, out)?;
            }
        }
    }
    Ok(())
}

fn encoded_value_len(value: &Value) -> Result<usize> {
    match value {
        Value::Null | Value::Bool(_) => Ok(1),
        Value::Number(number) => encoded_number_len(number),
        Value::String(text) => encoded_text_len(text),
        Value::Array(items) => items
            .iter()
            .try_fold(encoded_type_len_len(items.len() as u64), |total, item| {
                checked_encoded_len_add(total, encoded_value_len(item)?)
            }),
        Value::Object(map) => map.iter().try_fold(
            encoded_type_len_len(map.len() as u64),
            |total, (key, value)| {
                let total = checked_encoded_len_add(total, encoded_text_len(key)?)?;
                checked_encoded_len_add(total, encoded_value_len(value)?)
            },
        ),
    }
}

fn encoded_number_len(number: &Number) -> Result<usize> {
    if let Some(value) = number.as_u64() {
        Ok(encoded_type_len_len(value))
    } else if let Some(value) = number.as_i64() {
        let encoded = if value >= 0 {
            value as u64
        } else {
            (-1_i128 - value as i128) as u64
        };
        Ok(encoded_type_len_len(encoded))
    } else if number.as_f64().is_some() {
        Ok(9)
    } else {
        bail!("unsupported JSON number in wire value: {number}");
    }
}

fn encoded_text_len(text: &str) -> Result<usize> {
    checked_encoded_len_add(encoded_type_len_len(text.len() as u64), text.len())
}

fn encoded_type_len_len(len: u64) -> usize {
    match len {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn checked_encoded_len_add(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right)
        .context("canonical encoded length overflowed usize")
}

fn encode_number(number: &Number, out: &mut Vec<u8>) -> Result<()> {
    if let Some(value) = number.as_u64() {
        encode_type_len(0, value, out);
    } else if let Some(value) = number.as_i64() {
        if value >= 0 {
            encode_type_len(0, value as u64, out);
        } else {
            encode_type_len(1, (-1_i128 - value as i128) as u64, out);
        }
    } else if let Some(value) = number.as_f64() {
        out.push(0xfb);
        out.extend_from_slice(&value.to_bits().to_be_bytes());
    } else {
        bail!("unsupported JSON number in wire value: {number}");
    }
    Ok(())
}

fn encode_text(text: &str, out: &mut Vec<u8>) -> Result<()> {
    encode_type_len(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn encode_type_len(major: u8, len: u64, out: &mut Vec<u8>) {
    let major = major << 5;
    match len {
        0..=23 => out.push(major | len as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, len as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&len.to_be_bytes());
        }
    }
}

struct CborDecoder<'a> {
    payload: &'a [u8],
    offset: usize,
    limits: Option<DecodeLimits>,
    decoded_items: usize,
}

impl<'a> CborDecoder<'a> {
    fn new(payload: &'a [u8]) -> Self {
        Self {
            payload,
            offset: 0,
            limits: None,
            decoded_items: 0,
        }
    }

    fn new_bounded(payload: &'a [u8], limits: DecodeLimits) -> Self {
        Self {
            payload,
            offset: 0,
            limits: Some(limits),
            decoded_items: 0,
        }
    }

    fn finish(&self) -> Result<()> {
        if self.offset == self.payload.len() {
            Ok(())
        } else {
            bail!(
                "wire payload has {} trailing bytes",
                self.payload.len() - self.offset
            )
        }
    }

    fn decode_value(&mut self) -> Result<Value> {
        self.decode_value_at_depth(0)
    }

    fn decode_value_at_depth(&mut self, depth: usize) -> Result<Value> {
        self.note_item(depth)?;
        let initial = self.read_u8()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(Value::Number(Number::from(self.read_len(additional)?))),
            1 => {
                let raw = self.read_len(additional)?;
                let value = -1_i128 - raw as i128;
                let value: i64 = value
                    .try_into()
                    .context("negative integer is outside JSON-compatible i64 range")?;
                Ok(Value::Number(Number::from(value)))
            }
            2 => {
                let len = self.read_sized_len(additional, "byte string", 1)?;
                self.reserve_embedded_items(len)?;
                let bytes = self.read_bytes(len)?;
                Ok(Value::Array(
                    bytes
                        .iter()
                        .copied()
                        .map(|byte| Value::Number(Number::from(byte)))
                        .collect(),
                ))
            }
            3 => {
                let len = self.read_sized_len(additional, "text string", 1)?;
                let bytes = self.read_bytes(len)?;
                let text = std::str::from_utf8(bytes)
                    .context("wire text string is not valid UTF-8")?
                    .to_string();
                Ok(Value::String(text))
            }
            4 => {
                let len = self.read_sized_len(additional, "array", 1)?;
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.decode_value_at_depth(depth.saturating_add(1))?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.read_sized_len(additional, "map", 2)?;
                let mut map = Map::new();
                for _ in 0..len {
                    let key = self.decode_value_at_depth(depth.saturating_add(1))?;
                    let Value::String(key) = key else {
                        bail!("wire map key is not a text string");
                    };
                    let value = self.decode_value_at_depth(depth.saturating_add(1))?;
                    map.insert(key, value);
                }
                Ok(Value::Object(map))
            }
            7 => self.decode_simple(additional),
            _ => bail!("unsupported CBOR major type {major} in wire payload"),
        }
    }

    fn note_item(&mut self, depth: usize) -> Result<()> {
        let Some(limits) = self.limits else {
            return Ok(());
        };
        if depth > limits.max_depth {
            bail!(
                "canonical payload nesting depth {depth} exceeds bounded maximum {}",
                limits.max_depth
            );
        }
        self.decoded_items = self
            .decoded_items
            .checked_add(1)
            .context("canonical payload item counter overflow")?;
        if self.decoded_items > limits.max_items {
            bail!(
                "canonical payload item count exceeds bounded maximum {}",
                limits.max_items
            );
        }
        Ok(())
    }

    fn read_sized_len(
        &mut self,
        additional: u8,
        kind: &str,
        minimum_bytes_per_item: usize,
    ) -> Result<usize> {
        let raw = self.read_len(additional)?;
        let len = usize::try_from(raw)
            .with_context(|| format!("{kind} length is outside the host usize range"))?;
        let remaining = self.payload.len().saturating_sub(self.offset);
        let maximum_from_input = remaining / minimum_bytes_per_item;
        if len > maximum_from_input {
            bail!(
                "canonical {kind} declares {len} items/bytes but at most {maximum_from_input} fit in the remaining payload"
            );
        }
        if let Some(limits) = self.limits {
            let remaining_items = limits.max_items.saturating_sub(self.decoded_items);
            if len > remaining_items {
                bail!(
                    "canonical {kind} length {len} exceeds the bounded remaining item budget {remaining_items}"
                );
            }
        }
        Ok(len)
    }

    fn reserve_embedded_items(&mut self, count: usize) -> Result<()> {
        let Some(limits) = self.limits else {
            return Ok(());
        };
        self.decoded_items = self
            .decoded_items
            .checked_add(count)
            .context("canonical payload item counter overflow")?;
        if self.decoded_items > limits.max_items {
            bail!(
                "canonical payload item count exceeds bounded maximum {}",
                limits.max_items
            );
        }
        Ok(())
    }

    fn decode_simple(&mut self, additional: u8) -> Result<Value> {
        match additional {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            26 => {
                let mut bytes = [0_u8; 4];
                bytes.copy_from_slice(self.read_bytes(4)?);
                let value = f32::from_bits(u32::from_be_bytes(bytes)) as f64;
                let number = Number::from_f64(value).ok_or_else(|| anyhow!("non-finite f32"))?;
                Ok(Value::Number(number))
            }
            27 => {
                let mut bytes = [0_u8; 8];
                bytes.copy_from_slice(self.read_bytes(8)?);
                let value = f64::from_bits(u64::from_be_bytes(bytes));
                let number = Number::from_f64(value).ok_or_else(|| anyhow!("non-finite f64"))?;
                Ok(Value::Number(number))
            }
            other => bail!("unsupported CBOR simple value {other} in wire payload"),
        }
    }

    fn read_len(&mut self, additional: u8) -> Result<u64> {
        match additional {
            value @ 0..=23 => Ok(value as u64),
            24 => Ok(self.read_u8()? as u64),
            25 => Ok(u16::from_be_bytes(self.read_array()?) as u64),
            26 => Ok(u32::from_be_bytes(self.read_array()?) as u64),
            27 => Ok(u64::from_be_bytes(self.read_array()?)),
            31 => bail!("indefinite-length CBOR is not allowed on the O wire"),
            other => bail!("invalid CBOR length discriminator {other}"),
        }
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0_u8; N];
        bytes.copy_from_slice(self.read_bytes(N)?);
        Ok(bytes)
    }

    fn read_u8(&mut self) -> Result<u8> {
        let Some(byte) = self.payload.get(self.offset).copied() else {
            bail!("unexpected end of wire payload");
        };
        self.offset += 1;
        Ok(byte)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .context("wire payload offset overflow")?;
        if end > self.payload.len() {
            bail!("unexpected end of wire payload");
        }
        let bytes = &self.payload[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    #[derive(Debug, Deserialize, PartialEq, Serialize)]
    struct Fixture {
        z: u64,
        aa: String,
        a: bool,
    }

    #[test]
    fn canonical_map_order_and_round_trip_are_stable() {
        let fixture = Fixture {
            z: 42,
            aa: "value".to_string(),
            a: true,
        };
        let first = encode(&fixture).unwrap();
        let second = encode(&fixture).unwrap();
        assert_eq!(first, second);
        assert_eq!(decode::<Fixture>(&first).unwrap(), fixture);
    }

    #[test]
    fn insertion_order_does_not_change_bytes() {
        let left = BTreeMap::from([("aa", 2_u64), ("b", 1)]);
        let right = BTreeMap::from([("b", 1_u64), ("aa", 2)]);
        let expected = hex::decode("a261620162616102").unwrap();
        assert_eq!(encode(&left).unwrap(), expected);
        assert_eq!(encode(&right).unwrap(), expected);
    }

    #[test]
    fn encoded_len_matches_nested_canonical_payload() {
        let value = serde_json::json!({
            "short": [null, true, false, -1, 23, 24, 65_536],
            "a-much-longer-key": {
                "text": "hello",
                "nested": [{"z": 9, "aa": 10}, {"bytes": [0, 1, 255]}],
            },
        });

        assert_eq!(encoded_len(&value).unwrap(), encode(&value).unwrap().len());
    }

    #[test]
    fn encoded_len_matches_numeric_and_container_boundaries() {
        fn assert_matches(value: &Value) {
            assert_eq!(
                encoded_len(value).unwrap(),
                encode(value).unwrap().len(),
                "value: {value:?}"
            );
        }

        for unsigned in [
            0_u64,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            u64::MAX,
        ] {
            assert_matches(&Value::Number(Number::from(unsigned)));
        }
        for signed in [i64::MIN, -65_537, -65_536, -257, -256, -25, -24, -1] {
            assert_matches(&Value::Number(Number::from(signed)));
        }
        for length in [0_usize, 23, 24, 255, 256, 65_535, 65_536] {
            assert_matches(&Value::String("x".repeat(length)));
        }
        for length in [0_usize, 23, 24, 255, 256] {
            assert_matches(&Value::Array(vec![Value::Null; length]));
            let map = (0..length)
                .map(|index| (format!("key-{index}"), Value::Null))
                .collect::<Map<_, _>>();
            assert_matches(&Value::Object(map));
        }
    }

    #[test]
    fn encoded_len_matches_floats_and_multibyte_text() {
        for float in [-0.0, 0.0, -1.5, f64::MIN, f64::MAX] {
            assert_eq!(
                encoded_len(&float).unwrap(),
                encode(&float).unwrap().len(),
                "float: {float:?}"
            );
        }
        let text = "Ostadix 🦀 λ 日本語";
        assert_eq!(encoded_len(&text).unwrap(), encode(&text).unwrap().len());
    }

    #[test]
    fn signing_preimage_known_answer_pins_domain_length_and_body() {
        let preimage =
            signing_preimage(b"OSTADIX/HOSTED-JOURNAL/V2\0", &[0xa1, 0x61, 0x78, 0x01]).unwrap();

        assert_eq!(
            hex::encode(preimage),
            "4f5354414449582f484f535445442d4a4f55524e414c2f5632000000000000000004a1617801"
        );
    }

    #[test]
    fn registry_public_key_identity_remains_domain_separated() {
        assert_eq!(
            hex::encode(registry_public_key_id(&[0x42; 32])),
            "c17f43f677080cb8f77403e60826cd0b00c516e05038837f673b316fbcd46361"
        );
    }

    /// The smallest bound a check accepts is the depth it sees.
    fn depth_seen(accepts: impl Fn(usize) -> bool) -> usize {
        (0..64).find(|max_depth| accepts(*max_depth)).unwrap()
    }

    fn assert_probe_agrees<T: Serialize>(message: &T) {
        let lowered = serde_json::to_value(message).unwrap();
        let by_value = depth_seen(|max_depth| require_depth(&lowered, max_depth).is_ok());
        let by_probe = depth_seen(|max_depth| require_message_depth(message, max_depth).is_ok());
        assert_eq!(by_probe, by_value, "{lowered}");
        // Encoding and decoding agree with both.
        let encoded = encode_within_depth(message, by_value).unwrap();
        let limits = |max_depth| DecodeLimits {
            max_bytes: encoded.len(),
            max_items: encoded.len(),
            max_depth,
        };
        decode_bounded::<Value>(&encoded, limits(by_value)).unwrap();
        if by_value > 0 {
            assert!(encode_within_depth(message, by_value - 1).is_err());
            assert!(decode_bounded::<Value>(&encoded, limits(by_value - 1)).is_err());
        }
    }

    /// The probe that refuses a deep message before it is lowered sees the
    /// depth of the lowered value, for every way a message can lower.
    #[test]
    fn depth_probe_agrees_with_the_lowered_value() {
        use crate::value::{OValue, SeqKind, SetKind};

        #[derive(Serialize)]
        enum External {
            Unit,
            Newtype(Vec<u8>),
            Tuple(u8, Vec<Option<u8>>),
            EmptyTuple(),
            Struct { inner: Vec<Vec<u8>> },
            EmptyStruct {},
        }
        #[derive(Serialize)]
        struct Newtype(Vec<Vec<u8>>);
        #[derive(Serialize)]
        struct TupleStruct(u8, Vec<u8>);
        #[derive(Serialize)]
        struct UnitStruct;
        #[derive(Serialize)]
        #[serde(tag = "kind")]
        enum Internal {
            Fields { items: Vec<u8> },
            Map(BTreeMap<String, Vec<u8>>),
        }
        #[derive(Serialize)]
        #[serde(tag = "kind", content = "body")]
        enum Adjacent {
            Items(Vec<Vec<u8>>),
        }
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Untagged {
            Items(Vec<Vec<u8>>),
        }
        #[derive(Serialize)]
        struct Flattened {
            own: u8,
            #[serde(flatten)]
            rest: BTreeMap<String, Vec<u8>>,
        }
        struct Bytes(&'static [u8]);
        impl Serialize for Bytes {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(self.0)
            }
        }

        assert_probe_agrees(&7_u8);
        assert_probe_agrees(&"text");
        assert_probe_agrees(&());
        assert_probe_agrees(&Option::<Vec<u8>>::None);
        assert_probe_agrees(&Some(vec![1_u8]));
        assert_probe_agrees(&Vec::<u8>::new());
        assert_probe_agrees(&vec![Vec::<u8>::new()]);
        assert_probe_agrees(&(1_u8, vec![vec![2_u8]]));
        assert_probe_agrees(&BTreeMap::<String, u8>::new());
        assert_probe_agrees(&BTreeMap::from([("k".to_owned(), vec![vec![1_u8]])]));
        assert_probe_agrees(&External::Unit);
        assert_probe_agrees(&External::Newtype(vec![1]));
        assert_probe_agrees(&External::Newtype(vec![]));
        assert_probe_agrees(&External::Tuple(1, vec![Some(2), None]));
        assert_probe_agrees(&External::EmptyTuple());
        assert_probe_agrees(&External::Struct {
            inner: vec![vec![1]],
        });
        assert_probe_agrees(&External::EmptyStruct {});
        assert_probe_agrees(&Newtype(vec![vec![1]]));
        assert_probe_agrees(&TupleStruct(1, vec![2]));
        assert_probe_agrees(&UnitStruct);
        assert_probe_agrees(&Internal::Fields { items: vec![1] });
        assert_probe_agrees(&Internal::Map(BTreeMap::from([("k".to_owned(), vec![1])])));
        assert_probe_agrees(&Adjacent::Items(vec![vec![1]]));
        assert_probe_agrees(&Untagged::Items(vec![vec![1]]));
        assert_probe_agrees(&Flattened {
            own: 1,
            rest: BTreeMap::from([("k".to_owned(), vec![1])]),
        });
        assert_probe_agrees(&Bytes(&[]));
        assert_probe_agrees(&Bytes(&[1, 2]));
        assert_probe_agrees(&vec![Bytes(&[1])]);
        assert_probe_agrees(&serde_json::json!({"a": [1, {"b": [[], {}]}], "c": null}));

        let leaves = [
            OValue::Null,
            OValue::int(2),
            OValue::float(1.5),
            OValue::text("leaf"),
        ];
        let containers: [fn(OValue) -> OValue; 7] = [
            |value| OValue::List { v: vec![value] },
            |value| OValue::Map {
                v: [("k".to_owned(), value)].into_iter().collect(),
            },
            |value| OValue::Object {
                fields: [("k".to_owned(), value)].into_iter().collect(),
            },
            |value| OValue::Scope {
                bindings: [("k".to_owned(), value)].into_iter().collect(),
            },
            |value| OValue::EntriesMap {
                entries: vec![(OValue::Null, value)],
            },
            |value| OValue::Seq {
                kind: SeqKind::Tuple,
                items: vec![value],
            },
            |value| OValue::Set {
                kind: SetKind::Unordered,
                items: vec![value],
            },
        ];
        for leaf in &leaves {
            assert_probe_agrees(leaf);
            for outer in containers {
                assert_probe_agrees(&outer(leaf.clone()));
                for inner in containers {
                    assert_probe_agrees(&outer(inner(leaf.clone())));
                }
            }
        }
    }

    /// A message far past the bound is refused on a small stack: neither the
    /// refusal nor anything before it descends the whole message. A request
    /// holds its source directly, so it is the value that costs the probe
    /// most stack for each level.
    #[test]
    fn deep_message_is_refused_before_it_is_lowered() {
        use crate::value::{OValue, RequestKind};
        let wrappers: [fn(OValue) -> OValue; 2] = [
            |value| OValue::List { v: vec![value] },
            |value| OValue::Request {
                kind: RequestKind::Instantiate,
                source: Box::new(value),
                fingerprint: String::new(),
            },
        ];
        for wrap in wrappers {
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let mut deep = OValue::Null;
                    for _ in 0..100_000 {
                        deep = wrap(deep);
                    }
                    for max_depth in [56, 64] {
                        let error = encoded_len_within_depth(&deep, max_depth).unwrap_err();
                        assert!(error.to_string().contains("nesting depth"), "{error}");
                        let error = encode_within_depth(&deep, max_depth).unwrap_err();
                        assert!(error.to_string().contains("nesting depth"), "{error}");
                    }
                    // Dropping it would descend the whole value.
                    std::mem::forget(deep);
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }
}
