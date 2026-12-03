//! Evaluate integer vectors with the retained NativeIR reference interpreter.
//!
//! Usage: `ocore_native_interpret_vectors MODULE.native.json VECTORS.json RESULTS.json`
//!
//! VECTORS is `{"format":"ocore-native-interpret-vectors-v1","max_steps":N,
//! "vectors":[{"function":"f","args":["<decimal>",...]}]}`. For each vector
//! this calls `native_interpret::evaluate_with_step_limit` unchanged and
//! records one outcome: a value (its exact bits, in decimal), void, a trap
//! with its cause, or an exhausted step limit. RESULTS is
//! `ocore-native-interpret-results-v1`, compact JSON and a newline.
//!
//! A trap or step-limit outcome is recognised only by the interpreter's own
//! messages. Any other interpreter error (an unknown function, a module
//! outside the interpreter's subset, a wrong argument count) refuses the
//! whole module: exit status 1 and no results file. Wrong usage exits 2.
//!
//! This is a test oracle driver. It is not installed, and its results are
//! interpreter results, not native execution.

use std::path::Path;
use std::process::ExitCode;

use num_bigint::BigUint;
use ostadix_api::ocore::native_interpret::evaluate_with_step_limit;
use ostadix_api::ocore::native_ir::NativeModule;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const VECTORS_FORMAT: &str = "ocore-native-interpret-vectors-v1";
const RESULTS_FORMAT: &str = "ocore-native-interpret-results-v1";

/// Every interpreter error starts with this.
const PREFIX: &str = "native reference interpreter: ";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vectors {
    format: String,
    max_steps: u64,
    vectors: Vec<Vector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    function: String,
    args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TrapCause {
    DivisionByZero,
    ExplicitTrap,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum Outcome {
    Value { bits: String },
    Void,
    Trap { cause: TrapCause },
    StepLimit,
}

#[derive(Serialize)]
struct Results {
    format: &'static str,
    module_sha256: String,
    results: Vec<Outcome>,
}

/// The outcome an interpreter error message names, or `None` when the error
/// is not one of the four execution outcomes and refuses the module.
fn classify(message: &str) -> Option<Outcome> {
    let rest = message.strip_prefix(PREFIX)?;
    let trap = |cause| Some(Outcome::Trap { cause });
    if rest.starts_with("integer ") && rest.ends_with(" by zero trapped") {
        trap(TrapCause::DivisionByZero)
    } else if rest.starts_with("executed explicit trap in function ") {
        trap(TrapCause::ExplicitTrap)
    } else if rest.starts_with("executed unreachable in function ") {
        trap(TrapCause::Unreachable)
    } else if rest == "explicit execution step limit exhausted" {
        Some(Outcome::StepLimit)
    } else {
        None
    }
}

fn decimal(text: &str) -> Result<BigUint, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("argument {text:?} is not an unsigned decimal"));
    }
    BigUint::parse_bytes(text.as_bytes(), 10)
        .ok_or_else(|| format!("argument {text:?} is not an unsigned decimal"))
}

/// Evaluate every vector; an error refuses the whole module.
fn evaluate(module_bytes: &[u8], vectors_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let module = NativeModule::from_json(module_bytes).map_err(|error| error.message)?;
    let vectors: Vectors = serde_json::from_slice(vectors_bytes)
        .map_err(|error| format!("invalid vectors: {error}"))?;
    if vectors.format != VECTORS_FORMAT {
        return Err(format!(
            "vectors format is {:?}, expected {VECTORS_FORMAT:?}",
            vectors.format
        ));
    }
    let mut results = Vec::with_capacity(vectors.vectors.len());
    for (index, vector) in vectors.vectors.iter().enumerate() {
        let args = vector
            .args
            .iter()
            .map(|arg| decimal(arg))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("vector {index}: {error}"))?;
        let outcome =
            match evaluate_with_step_limit(&module, &vector.function, &args, vectors.max_steps) {
                Ok(Some(bits)) => Outcome::Value {
                    bits: bits.to_str_radix(10),
                },
                Ok(None) => Outcome::Void,
                Err(error) => classify(&error.message).ok_or_else(|| {
                    format!("vector {index} ({}): {}", vector.function, error.message)
                })?,
            };
        results.push(outcome);
    }
    let mut bytes = serde_json::to_vec(&Results {
        format: RESULTS_FORMAT,
        module_sha256: hex::encode(Sha256::digest(module_bytes)),
        results,
    })
    .map_err(|error| format!("serialize results: {error}"))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn run(module: &Path, vectors: &Path, results: &Path) -> Result<(), String> {
    let read = |path: &Path| {
        std::fs::read(path).map_err(|error| format!("read {}: {error}", path.display()))
    };
    // RESULTS may not name an input: it is removed below.
    for input in [module, vectors] {
        if same_file(results, input) {
            return Err(format!(
                "results {} would replace the input {}",
                results.display(),
                input.display()
            ));
        }
    }
    // An old results file must not survive a refusal.
    match std::fs::remove_file(results) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("remove {}: {error}", results.display())),
    }
    let bytes = evaluate(&read(module)?, &read(vectors)?)?;
    std::fs::write(results, bytes).map_err(|error| format!("write {}: {error}", results.display()))
}

/// Whether two paths name one file: the same path, or through symbolic or
/// hard links the same existing file.
fn same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        #[cfg(unix)]
        (Ok(left), Ok(right)) => {
            use std::os::unix::fs::MetadataExt;
            left.dev() == right.dev() && left.ino() == right.ino()
        }
        _ => match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
            (Ok(left), Ok(right)) => left == right,
            _ => false,
        },
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [module, vectors, results] = args.as_slice() else {
        eprintln!(
            "usage: ocore_native_interpret_vectors MODULE.native.json VECTORS.json RESULTS.json"
        );
        return ExitCode::from(2);
    };
    match run(module.as_ref(), vectors.as_ref(), results.as_ref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ocore_native_interpret_vectors: refused: {error}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// i32 functions: `quot` divides, `trapped` executes an explicit trap,
    /// `dead` reaches `unreachable`, `spin` loops forever, `nothing` returns
    /// void.
    fn module() -> Vec<u8> {
        let value = |id: u64| serde_json::json!({"kind":"value","id":id});
        let function = |name: &str, params: Vec<u64>, result: u64, blocks| {
            serde_json::json!({
                "name":name, "linkage":"external",
                "signature":{"params":params.clone(), "result":result, "abi":"c", "variadic":false},
                "params":params.iter().enumerate()
                    .map(|(id, ty)| serde_json::json!({"id":id, "ty":ty}))
                    .collect::<Vec<_>>(),
                "entry":0, "blocks":blocks})
        };
        serde_json::to_vec(&serde_json::json!({
            "format":"ocore-native-module-v1", "name":"interpret-vectors-tests",
            "target":{"triple":"x86_64-unknown-linux-gnu", "data_layout":"e-p:64:64-i64:64",
                      "pointer_bits":64, "little_endian":true},
            "semantics":"llvm_defined_behavior_v1",
            "types":[{"kind":"void"},{"kind":"int","bits":32}],
            "globals":[],
            "functions":[
                function("quot", vec![1, 1], 1, serde_json::json!([{"id":0, "instructions":[
                    {"result":{"id":2,"ty":1},"operation":{"op":"binary","kind":"u_div",
                        "lhs":value(0),"rhs":value(1),"flags":[]}}],
                    "terminator":{"op":"return","value":value(2)}}])),
                function("trapped", vec![], 1, serde_json::json!([{"id":0, "instructions":[
                    {"result":null,"operation":{"op":"trap"}}],
                    "terminator":{"op":"unreachable"}}])),
                function("dead", vec![], 1, serde_json::json!([{"id":0, "instructions":[],
                    "terminator":{"op":"unreachable"}}])),
                function("spin", vec![], 1, serde_json::json!([
                    {"id":0, "instructions":[], "terminator":{"op":"jump","target":1}},
                    {"id":1, "instructions":[], "terminator":{"op":"jump","target":1}}])),
                function("nothing", vec![], 0, serde_json::json!([{"id":0, "instructions":[],
                    "terminator":{"op":"return","value":null}}]))],
            "provenance":{"input_sha256":"0".repeat(64), "frontend":"interpret-vectors-tests",
                          "frontend_version":"1", "importer":"interpret-vectors-tests",
                          "importer_version":"1", "source_function_count":5,
                          "source_global_count":0, "refinements":[]}
        }))
        .unwrap()
    }

    fn message(module: &NativeModule, function: &str, args: &[u64], steps: u64) -> String {
        let args: Vec<BigUint> = args.iter().map(|arg| BigUint::from(*arg)).collect();
        evaluate_with_step_limit(module, function, &args, steps)
            .unwrap_err()
            .message
    }

    /// The four messages come from real interpreter runs, so a change to any
    /// of them fails here instead of silently becoming a module refusal.
    #[test]
    fn the_four_interpreter_messages_are_pinned_and_classified() {
        let module = NativeModule::from_json(&module()).unwrap();
        let cases = [
            (
                message(&module, "quot", &[7, 0], 1000),
                "native reference interpreter: integer UDiv by zero trapped",
                Outcome::Trap {
                    cause: TrapCause::DivisionByZero,
                },
            ),
            (
                message(&module, "trapped", &[], 1000),
                "native reference interpreter: executed explicit trap in function \"trapped\", block 0",
                Outcome::Trap {
                    cause: TrapCause::ExplicitTrap,
                },
            ),
            (
                message(&module, "dead", &[], 1000),
                "native reference interpreter: executed unreachable in function \"dead\", block 0",
                Outcome::Trap {
                    cause: TrapCause::Unreachable,
                },
            ),
            (
                message(&module, "spin", &[], 1000),
                "native reference interpreter: explicit execution step limit exhausted",
                Outcome::StepLimit,
            ),
        ];
        for (actual, expected, outcome) in cases {
            assert_eq!(actual, expected);
            assert_eq!(classify(&actual), Some(outcome), "{actual}");
        }
        let unknown = message(&module, "missing", &[], 1000);
        assert!(unknown.starts_with(PREFIX), "{unknown}");
        assert_eq!(classify(&unknown), None);
        // A function name that spells another message is not mistaken for it.
        assert_eq!(
            classify("native reference interpreter: unknown entry function \"executed unreachable in function \""),
            None
        );
        assert_eq!(classify("integer UDiv by zero trapped"), None);
    }

    #[test]
    fn vectors_produce_the_results_document_and_errors_refuse_the_module() {
        let module = module();
        let vectors = serde_json::to_vec(&serde_json::json!({
            "format":VECTORS_FORMAT, "max_steps":1000,
            "vectors":[
                {"function":"quot","args":["4294967295","16"]},
                {"function":"quot","args":["5","0"]},
                {"function":"trapped","args":[]},
                {"function":"dead","args":[]},
                {"function":"spin","args":[]},
                {"function":"nothing","args":[]}]
        }))
        .unwrap();
        let results = evaluate(&module, &vectors).unwrap();
        assert_eq!(results.last(), Some(&b'\n'));
        let parsed: serde_json::Value = serde_json::from_slice(&results).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "format":RESULTS_FORMAT,
                "module_sha256":hex::encode(Sha256::digest(&module)),
                "results":[
                    {"outcome":"value","bits":"268435455"},
                    {"outcome":"trap","cause":"division_by_zero"},
                    {"outcome":"trap","cause":"explicit_trap"},
                    {"outcome":"trap","cause":"unreachable"},
                    {"outcome":"step_limit"},
                    {"outcome":"void"}]
            })
        );
        for vectors in [
            serde_json::json!({"format":VECTORS_FORMAT, "max_steps":10,
                "vectors":[{"function":"missing","args":[]}]}),
            serde_json::json!({"format":VECTORS_FORMAT, "max_steps":10,
                "vectors":[{"function":"quot","args":["1"]}]}),
            serde_json::json!({"format":VECTORS_FORMAT, "max_steps":10,
                "vectors":[{"function":"quot","args":["-1","2"]}]}),
            serde_json::json!({"format":"other", "max_steps":10, "vectors":[]}),
            serde_json::json!({"format":VECTORS_FORMAT, "vectors":[]}),
        ] {
            let bytes = serde_json::to_vec(&vectors).unwrap();
            assert!(evaluate(&module, &bytes).is_err(), "{vectors}");
        }
    }

    #[test]
    fn results_naming_an_input_are_refused_and_old_results_removed() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("m.json"), module()).unwrap();
        let vectors = serde_json::to_vec(&serde_json::json!({
            "format":VECTORS_FORMAT, "max_steps":100,
            "vectors":[{"function":"quot","args":["9","3"]}]
        }))
        .unwrap();
        std::fs::write(path("v.json"), &vectors).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(path("v.json"), path("link.json")).unwrap();
        let mut aliases = vec![path("m.json"), path("v.json")];
        if cfg!(unix) {
            aliases.push(path("link.json"));
        }
        for results in aliases {
            let error = run(&path("m.json"), &path("v.json"), &results).unwrap_err();
            assert!(error.contains("would replace the input"), "{error}");
            assert_eq!(std::fs::read(path("m.json")).unwrap(), module());
            assert_eq!(std::fs::read(path("v.json")).unwrap(), vectors);
        }
        run(&path("m.json"), &path("v.json"), &path("r.json")).unwrap();
        assert!(path("r.json").exists());
        // A refused run leaves no earlier results behind.
        std::fs::write(path("bad.json"), b"{}").unwrap();
        assert!(run(&path("m.json"), &path("bad.json"), &path("r.json")).is_err());
        assert!(!path("r.json").exists());
    }

    /// A division trap is recognised only by the interpreter's own message.
    /// Any other message that mentions division by zero, including a real
    /// one naming a function called "by zero", refuses the module.
    #[test]
    fn only_the_interpreter_division_message_is_a_division_trap() {
        let module_bytes = module();
        let module = NativeModule::from_json(&module_bytes).unwrap();
        let unknown = message(&module, "by zero", &[], 1000);
        assert_eq!(
            unknown,
            "native reference interpreter: unknown entry function \"by zero\""
        );
        for text in [
            unknown.as_str(),
            "native reference interpreter: integer UDiv by zero",
            "native reference interpreter: division by zero trapped",
            "native reference interpreter: integer UDiv by zero trapped in function \"f\"",
        ] {
            assert_eq!(
                classify(text),
                None,
                "only the interpreter's exact division message is a division trap: {text}"
            );
        }
        let vectors = serde_json::to_vec(&serde_json::json!({
            "format":VECTORS_FORMAT, "max_steps":10,
            "vectors":[{"function":"by zero","args":[]}]
        }))
        .unwrap();
        let result = evaluate(&module_bytes, &vectors);
        assert!(
            result
                .as_ref()
                .is_err_and(|error| error.contains("unknown entry function")),
            "an unknown function named \"by zero\" must refuse the module: {:?}",
            result.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        );
    }

    /// A hard link to an input is that input: RESULTS naming one is refused,
    /// as the same path or a symbolic link is, and nothing is removed.
    #[cfg(unix)]
    #[test]
    fn results_hard_linked_to_an_input_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("m.json"), module()).unwrap();
        let vectors = serde_json::to_vec(&serde_json::json!({
            "format":VECTORS_FORMAT, "max_steps":100,
            "vectors":[{"function":"quot","args":["9","3"]}]
        }))
        .unwrap();
        std::fs::write(path("v.json"), &vectors).unwrap();
        std::fs::hard_link(path("m.json"), path("m-link.json")).unwrap();
        std::fs::hard_link(path("v.json"), path("v-link.json")).unwrap();
        for (link, bytes) in [("m-link.json", module()), ("v-link.json", vectors.clone())] {
            let result = run(&path("m.json"), &path("v.json"), &path(link));
            assert!(
                result
                    .as_ref()
                    .is_err_and(|error| error.contains("would replace the input")),
                "RESULTS hard-linked to an input must be refused: {link}: {result:?}"
            );
            assert_eq!(
                std::fs::read(path(link)).unwrap(),
                bytes,
                "a refused RESULTS link must be left in place: {link}"
            );
        }
        assert_eq!(std::fs::read(path("m.json")).unwrap(), module());
        assert_eq!(std::fs::read(path("v.json")).unwrap(), vectors);
    }
}
