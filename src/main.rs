use anyhow::{bail, Context, Result};
use rustyline::{error::ReadlineError, DefaultEditor};
use std::collections::{HashMap, HashSet, VecDeque};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::time::Instant;

use o_lang::eval::Evaluator;
use o_lang::parser::Parser;
use o_lang::shims::ExtractedShims;
use o_lang::value::OValue;

mod cli_source_structure;
mod eager_block;
mod run_signals;

fn main() -> Result<()> {
    if o_lang::backend::run_backend_from_env_args()? {
        return Ok(());
    }

    if let Err(error) = run_cli() {
        eprintln!("{}", o_lang::cli_diagnostics::render_error("O", &error));
        std::process::exit(1);
    }
    Ok(())
}

fn run_cli() -> Result<()> {
    let mut args = env::args().skip(1).collect::<VecDeque<_>>();
    if print_version_if_requested(&args)? {
        return Ok(());
    }
    if args.front().is_some_and(|arg| arg == "--tags") {
        args.pop_front();
        let json = match args.make_contiguous() {
            [] => false,
            [flag] if flag == "--json" => true,
            _ => bail!("usage: O --tags [--json]"),
        };
        return print_tags(&mut io::stdout(), json);
    }
    let backends = registered_backends();
    let mut backend_grants = Vec::new();
    let mut json_output = false;
    let mut check_only = false;
    let mut crossing_evidence = false;
    let mut morphism_contract = None;
    let mut eval_source: Option<String> = None;
    let mut from_stdin = false;
    let mut local_workers = None;
    let mut required_source_sha256: Option<String> = None;
    let mut required_execution_intent_sha256: Option<String> = None;
    while args.front().is_some_and(|arg| {
        matches!(
            arg.as_str(),
            "--backend-grant"
                | "--executor"
                | "--workers"
                | "--json"
                | "--quiet"
                | "--check"
                | "--crossing-evidence"
                | "--morphism-contract"
                | "--eval"
                | "--stdin"
                | "-e"
                | "--require-source-sha256"
                | "--require-execution-intent-sha256"
        )
    }) {
        match args.pop_front().unwrap().as_str() {
            "--backend-grant" => backend_grants.push(
                args.pop_front()
                    .context("--backend-grant requires NAME=LANG[:RIGHT,...]")?,
            ),
            "--json" => json_output = true,
            "--quiet" => o_lang::process::set_quiet(true),
            "--stdin" => {
                if from_stdin {
                    bail!("--stdin may be supplied only once");
                }
                from_stdin = true;
            }
            "--check" => check_only = true,
            "--crossing-evidence" => {
                crossing_evidence = true;
                json_output = true;
            }
            "--morphism-contract" => {
                let name = args
                    .pop_front()
                    .context("--morphism-contract requires python-plain-data-lossless")?;
                if name != "python-plain-data-lossless" {
                    bail!("unsupported morphism contract {name:?}; supported: python-plain-data-lossless");
                }
                morphism_contract = Some(
                    o_lang::backend_morphism::BackendCrossingContractV1::PythonPlainDataLossless,
                );
            }
            "--eval" | "-e" => {
                eval_source = Some(
                    args.pop_front()
                        .context("--eval requires an O expression")?,
                );
            }
            "--executor" => {
                let choice = args
                    .pop_front()
                    .context("--executor requires `serial` or `graph`")?;
                match choice.as_str() {
                    "serial" => env::set_var("O_EXECUTOR", "serial"),
                    "graph" => env::set_var("O_EXECUTOR", "graph"),
                    other => bail!("unknown --executor value `{other}` (expected serial or graph)"),
                }
            }
            "--workers" => {
                let raw = args
                    .pop_front()
                    .context("--workers requires a positive integer")?;
                let workers = raw
                    .parse::<usize>()
                    .with_context(|| format!("invalid --workers value `{raw}`"))?;
                if workers == 0 {
                    bail!("--workers must be at least 1");
                }
                local_workers = Some(workers);
            }
            "--require-source-sha256" => {
                if required_source_sha256.is_some() {
                    bail!("--require-source-sha256 may be supplied only once");
                }
                required_source_sha256 = Some(
                    args.pop_front()
                        .context("--require-source-sha256 requires a SHA-256 digest")?,
                );
            }
            "--require-execution-intent-sha256" => {
                if required_execution_intent_sha256.is_some() {
                    bail!("--require-execution-intent-sha256 may be supplied only once");
                }
                required_execution_intent_sha256 = Some(
                    args.pop_front()
                        .context("--require-execution-intent-sha256 requires a SHA-256 digest")?,
                );
            }
            _ => unreachable!(),
        }
    }

    if crossing_evidence
        && (check_only
            || env::var("O_EXECUTOR").is_ok_and(|value| value.eq_ignore_ascii_case("serial")))
    {
        bail!("--crossing-evidence requires graph execution (not --check or --executor serial)");
    }

    let required_execution_intent = match (
        required_source_sha256.as_deref(),
        required_execution_intent_sha256.as_deref(),
    ) {
        (Some(source), Some(intent)) => Some((source, intent)),
        (Some(_), None) | (None, Some(_)) => bail!(
            "--require-source-sha256 and --require-execution-intent-sha256 must be supplied together"
        ),
        (None, None) => None,
    };
    if required_execution_intent.is_some() {
        if from_stdin
            || eval_source.is_some()
            || check_only
            || matches!(
                args.front().map(String::as_str),
                None | Some("--repl") | Some("-i")
            )
        {
            bail!("required execution-intent gating accepts a .O input file only");
        }
        if !backend_grants.is_empty() {
            bail!(
                "required execution-intent gating does not accept --backend-grant because caller-owned initial authority is outside execution-intent/v1"
            );
        }
    }

    // Reserve stdin for exactly one source. Reject ambiguous requests before
    // reading the pipe, falling through to the REPL or resolving a shim path.
    if args.iter().any(|arg| arg == "--stdin")
        || (from_stdin && (eval_source.is_some() || !args.is_empty()))
    {
        bail!("--stdin takes one complete O program without --eval, a file, or a REPL");
    }
    // A misplaced flag must never become a shim directory for execution.
    // An expression supplied to --eval has already been consumed as data.
    if args.iter().any(|arg| arg == "--check") {
        bail!("place --check before the input, for example O --check hello.O");
    }
    if check_only && matches!(args.front().map(String::as_str), Some("--repl" | "-i")) {
        bail!("--check cannot enter the REPL. Use --check --stdin to parse a program.");
    }
    if check_only && args.is_empty() && !from_stdin && eval_source.is_none() {
        bail!("missing input file for --check. Supply a file, --eval EXPR or --stdin.");
    }
    // No args in an interactive terminal → REPL.
    // In non-interactive contexts, missing args is a usage error so shell tests
    // and scripts do not silently enter and exit the REPL.
    match args.front().map(String::as_str) {
        Some("--help") | Some("-h") => {
            print_usage(&mut io::stdout())?;
            return Ok(());
        }
        None if !from_stdin
            && eval_source.is_none()
            && io::stdin().is_terminal()
            && io::stderr().is_terminal() =>
        {
            let (shim_dir, _shim_guard) = resolve_shim_dir(None)?;
            return run_repl(
                shim_dir,
                backends,
                &backend_grants,
                local_workers,
                morphism_contract,
            );
        }
        None if !from_stdin && eval_source.is_none() => {
            print_usage(&mut io::stderr())?;
            bail!("missing input file (pass a .O file or use --repl)");
        }
        Some("--repl") | Some("-i") => {
            args.pop_front();
            let (shim_dir, _shim_guard) = resolve_shim_dir(args.pop_front().map(PathBuf::from))?;
            if let Some(extra) = args.pop_front() {
                print_usage(&mut io::stderr())?;
                bail!("unexpected extra argument after --repl: {}", extra);
            }
            return run_repl(
                shim_dir,
                backends,
                &backend_grants,
                local_workers,
                morphism_contract,
            );
        }
        _ => {}
    }

    let (input_path, source) = match eval_source {
        Some(src) => ("<eval>".to_string(), src),
        None if from_stdin => {
            let mut source = String::new();
            io::stdin()
                .read_to_string(&mut source)
                .context("expected UTF-8 O source on standard input")?;
            if source.trim().is_empty() {
                bail!("expected a nonempty O program on standard input");
            }
            ("<stdin>".to_string(), source)
        }
        None => {
            let path = args.pop_front().unwrap();
            let text = match fs::read_to_string(&path) {
                Err(err) if check_only && err.kind() == io::ErrorKind::IsADirectory => {
                    return Err(err).context(
                        "Use `o check FILE.O` for a single document or `o plan DIRECTORY` to preview a project without executing it.",
                    );
                }
                result => result.with_context(|| format!("failed to read input file: {}", path))?,
            };
            (path, text)
        }
    };
    // Hash the bytes actually read, before the optional shebang is stripped.
    // This is descriptive input identity; only the explicit native intent gate
    // below binds it to an expected source/intent pair before dispatch.
    let source_sha256 = (json_output || required_execution_intent.is_some())
        .then(|| o_lang::evidence::source_sha256(source.as_bytes()));
    let (shim_dir, _shim_guard) = resolve_shim_dir(args.pop_front().map(PathBuf::from))?;
    if let Some(extra) = args.pop_front() {
        print_usage(&mut io::stderr())?;
        bail!("unexpected extra argument: {}", extra);
    }

    let executable_source = if source.starts_with("#!") {
        source
            .find('\n')
            .map(|nl| &source[nl + 1..])
            .unwrap_or_default()
    } else {
        &source
    };

    let start = Instant::now();
    let mut parser = Parser::new(executable_source, &backends);
    let nodes = match parser.parse() {
        Ok(nodes) => nodes,
        Err(e) => return fail_stage(json_output, "parse", e, &input_path, &source, None),
    };

    if check_only {
        let warning = cli_source_structure::literal_tag_warning(executable_source, &nodes);
        if json_output {
            let mut structure = cli_source_structure::describe(&nodes);
            if let Some(message) = warning {
                structure["literal_tag_warning"] = serde_json::json!({"message": message});
            }
            println!(
                "{}",
                serde_json::json!({ "ok": true, "stage": "parse", "input": input_path,
                    "source_structure": structure })
            );
        } else {
            if let Some(message) = warning {
                o_lang::cli_diagnostics::show_notice(&format!("warning: {message}\n"));
            }
            if let Some(message) =
                cli_source_structure::initial_binding_warning(executable_source, &nodes)
            {
                o_lang::cli_diagnostics::show_notice(&format!("warning: {message}\n"));
            }
            println!("ok");
        }
        return Ok(());
    }

    let mut evaluator = Evaluator::new(shim_dir).with_registered_backends(backends);
    if crossing_evidence {
        evaluator = evaluator.with_crossing_observations();
    }
    if let Some(contract) = morphism_contract {
        evaluator = evaluator.with_morphism_contract(contract);
    }
    if let Some(workers) = local_workers {
        evaluator = evaluator.with_local_worker_parallelism(workers);
    }
    let mut scope = HashMap::new();
    for grant in &backend_grants {
        evaluator.install_backend_grant(grant, &mut scope)?;
    }
    // Both graph and serial evaluation pass through native V6 admission;
    // admission presence alone does not identify the executor that ran.
    let execution_mode = env::var("O_EXECUTOR")
        .unwrap_or_else(|_| "graph".to_string())
        .to_ascii_lowercase();
    let signals =
        run_signals::RunSignals::new().context("install evaluator cancellation signals")?;
    let execution = (|| -> Result<i32> {
        let evaluation = match required_execution_intent {
            Some((expected_source_sha256, expected_execution_intent_sha256)) => evaluator
                .eval_document_with_scope_requiring_execution_intent_controlled(
                    nodes,
                    &mut scope,
                    source_sha256
                        .as_deref()
                        .expect("required intent pair computes the source digest"),
                    expected_source_sha256,
                    expected_execution_intent_sha256,
                    signals.cancellation().clone(),
                    None,
                ),
            None => evaluator.eval_document_with_scope_controlled(
                nodes,
                &mut scope,
                signals.cancellation().clone(),
                None,
            ),
        };
        show_lossy_crossings(&evaluator);
        let crossing_records = if crossing_evidence {
            let observations = evaluator
                .last_execution_trace()
                .map(|trace| trace.backend_crossings.as_slice())
                .unwrap_or_default();
            Some(
                observations
                    .iter()
                    .map(|observation| {
                        Ok(serde_json::json!({
                            "sha256": observation.digest().map_err(anyhow::Error::msg)?,
                            "observation": observation,
                        }))
                    })
                    .collect::<Result<Vec<_>>>()?,
            )
        } else {
            None
        };
        // a partially failed batch is an error at the api boundary; the cli
        // still prints its value, then each member error once.
        let (evaluation, failed_batch_members) = match evaluation {
            Err(error) if error.is::<o_lang::eval::BatchMemberFailures>() => {
                let partial = error
                    .downcast::<o_lang::eval::BatchMemberFailures>()
                    .expect("checked batch failure type");
                (Ok(partial.value), partial.failures)
            }
            other => (other, Vec::new()),
        };
        let result = match evaluation {
            Ok(result) => result,
            Err(e) if crossing_evidence => {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false, "stage": "eval", "error": format!("{e:#}"),
                        "execution_evidence": observed_graph_execution(Some(&evaluator)),
                        "backend_crossings": crossing_records,
                        "crossing_coverage": "direct-admitted-graph-bindings-and-lifted-results",
                    })
                );
                return Ok(1);
            }
            Err(e) => {
                return fail_stage(
                    json_output,
                    "eval",
                    e,
                    &input_path,
                    &source,
                    Some(&evaluator),
                )
                .map(|()| 0)
            }
        };

        let elapsed = start.elapsed();
        if json_output {
            let mut envelope = serde_json::json!({
                "ok": failed_batch_members.is_empty(),
                "value": result,
                "type": result.type_name(),
                "elapsed_ms": elapsed.as_millis() as u64,
            });
            let admission = evaluator.last_execution_admission();
            envelope["execution_evidence"] = serde_json::json!({
                "schema": "ostadix.native-execution-evidence/v1",
                "execution_mode": execution_mode,
                "source_sha256": source_sha256,
                "source_identity_scope": "submitted_utf8_before_shebang_removal",
                "parsed_source_sha256": o_lang::evidence::source_sha256(executable_source.as_bytes()),
                "result_content_identity": result.content_identity(),
                "source_intent_gate": required_execution_intent.map(|(source, intent)| {
                    serde_json::json!({
                        "verified": true,
                        "source_sha256": source,
                        "execution_intent_sha256": intent,
                    })
                }),
                "admission": admission.map(|admission| {
                    let bindings = admission.bindings();
                    serde_json::json!({
                        "schema": admission.schema(),
                        "oir_sha256": bindings.oir_sha256,
                        "plan_sha256": bindings.plan_sha256,
                        "analyzed_graph_sha256": bindings.analyzed_graph_sha256,
                        "evidence_sha256": admission.evidence_sha256(),
                        "admitted_graph_sha256": admission.admitted_graph_sha256(),
                        "admission_sha256": admission.admission_sha256(),
                    })
                }),
            });
            let observed = observed_graph_execution(Some(&evaluator));
            envelope["execution_evidence"]["trace"] = observed["trace"].clone();
            envelope["execution_evidence"]["native_leaves"] = observed["native_leaves"].clone();
            envelope["execution_evidence"]["admission"] = observed["admission"].clone();
            if let Some(records) = crossing_records {
                envelope["backend_crossings"] = serde_json::json!(records);
                envelope["crossing_coverage"] =
                    serde_json::json!("direct-admitted-graph-bindings-and-lifted-results");
            }
            if !failed_batch_members.is_empty() {
                envelope["failed_batch_members"] = serde_json::json!(failed_batch_members
                    .iter()
                    .map(|failure| serde_json::json!({
                        "member": failure.member,
                        "node": failure.node.0,
                        "error": failure.message,
                    }))
                    .collect::<Vec<_>>());
            }
            println!("{envelope}");
        } else {
            print_result(&result);
            for failure in &failed_batch_members {
                eprintln!(
                    "error: batch member {} failed\n{}",
                    failure.member, failure.message
                );
            }
        }

        if !json_output && io::stderr().is_terminal() {
            if elapsed.as_millis() < 1000 {
                eprintln!("\x1b[2m  {} ms\x1b[0m", elapsed.as_millis());
            } else {
                eprintln!("\x1b[2m  {:.2} s\x1b[0m", elapsed.as_secs_f64());
            }
        }

        if !failed_batch_members.is_empty() {
            return Ok(1);
        }
        Ok(0)
    })();
    // Backend/process and extracted-shim owners must settle before restoring
    // the signal's default termination behavior, including error envelopes.
    drop(scope);
    drop(evaluator);
    drop(_shim_guard);
    if let Some(signal) = signals.finish() {
        if let Err(error) = &execution {
            eprintln!("{}", o_lang::cli_diagnostics::render_error("O", error));
        }
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        run_signals::terminate(signal);
    }
    match execution? {
        0 => Ok(()),
        code => std::process::exit(code),
    }
}

/// Say on stderr when the last document wrote a value into a receiver that
/// cannot hold it exactly.
fn show_lossy_crossings(evaluator: &Evaluator) {
    let notices = evaluator.lossy_crossing_notices();
    o_lang::cli_diagnostics::show_notice(&o_lang::cli_diagnostics::lossy_crossing_text(&notices));
}

/// Report a parse or eval failure. In `--json` mode a structured error object
/// is printed to stdout so agents and tooling can consume it; the process
/// still exits non-zero in both modes.
fn fail_stage(
    json_output: bool,
    stage: &str,
    err: anyhow::Error,
    input: &str,
    source: &str,
    evaluator: Option<&Evaluator>,
) -> Result<()> {
    if json_output {
        println!(
            "{}",
            serde_json::json!({ "ok": false, "stage": stage, "error": format!("{err:#}"),
                "execution_evidence": observed_graph_execution(evaluator) })
        );
    }
    let error = err.context(match stage {
        "parse" => "failed to parse .O source",
        "eval" => "failed to evaluate .O document",
        _ => "failed to run .O source",
    });
    if json_output {
        return Err(error);
    }
    let report =
        o_lang::cli_diagnostics::render_o_error("O", &error, input, source, stage, evaluator);
    Err(o_lang::cli_diagnostics::with_human_diagnostic(
        error, report,
    ))
}

/// Project retained execution observations. Static plans never manufacture
/// execution events or resource publications, including on a failed run.
fn observed_graph_execution(evaluator: Option<&Evaluator>) -> serde_json::Value {
    use o_lang::eval::TraceEvent;
    use o_lang::ir::PlanNodeKind;
    let trace = evaluator.and_then(Evaluator::last_execution_trace).map(|trace| {
        let events = trace.events.iter().map(|event| match event {
            TraceEvent::NodeReady(id) => serde_json::json!({"event":"ready","plan_node":id.0}),
            TraceEvent::NodeStarted(id) => serde_json::json!({"event":"started","plan_node":id.0}),
            TraceEvent::NodeFinished {id,value_type,fingerprint} => serde_json::json!({"event":"finished","plan_node":id.0,"value_type":value_type,"fingerprint":fingerprint}),
            TraceEvent::NodeFailed {id,message} => serde_json::json!({"event":"failed","plan_node":id.0,"message":message}),
            TraceEvent::NodeDiscarded {id,reason} => serde_json::json!({"event":"discarded","plan_node":id.0,"reason":reason}),
        }).collect::<Vec<_>>();
        serde_json::json!({"schema":"ostadix.graph-execution-trace/v1","events":events,
            "source_renderings":trace.source_renderings,
            "source_rendering_scope":"actual-source-fragment-preparation; trusted-inline-presentation-only-workers-excluded; not-guest-execution",
            "publications":trace.publications,
            "publication_scope":"actual-successful-semantic-settlement-outputs"})
    });
    let admitted = evaluator.and_then(Evaluator::last_execution_admission);
    let admission = admitted.map(|admission| {
        let bindings = admission.bindings();
        serde_json::json!({"schema":admission.schema(),"oir_sha256":bindings.oir_sha256,
            "plan_sha256":bindings.plan_sha256,"analyzed_graph_sha256":bindings.analyzed_graph_sha256,
            "evidence_sha256":admission.evidence_sha256(),"admitted_graph_sha256":admission.admitted_graph_sha256(),
            "admission_sha256":admission.admission_sha256(),"executable_manifest_sha256":bindings.executable_manifest_sha256})
    });
    let mut leaves = Vec::new();
    if let (Some(admission), Some(plan)) =
        (admitted, evaluator.and_then(Evaluator::last_execution_plan))
    {
        for node in &plan.nodes {
            if let PlanNodeKind::NativeI64 {
                descriptor: Some(descriptor),
                ..
            } = &node.kind
            {
                let key = o_lang::evidence::source_sha256(descriptor.as_bytes());
                if let Some(manifest) = admission
                    .executable_manifest()
                    .native_leaves
                    .iter()
                    .find(|leaf| leaf.descriptor_sha256 == key)
                {
                    let mut record =
                        serde_json::to_value(manifest).expect("serialize native manifest identity");
                    // the admission digest binds the working directory the
                    // tools ran in; the evidence never publishes it, since it is
                    // a local path and not part of what the leaf computes.
                    if let Some(record) = record.as_object_mut() {
                        record.remove("tool_working_directory");
                        // the tools' absolute paths are local too; the file
                        // name and the bound executable hash identify them.
                        for tool in ["assembler", "linker"] {
                            if let Some(invocation) = record
                                .get_mut(tool)
                                .and_then(|tool| tool.get_mut("invocation"))
                            {
                                let name = invocation
                                    .as_str()
                                    .and_then(|path| std::path::Path::new(path).file_name())
                                    .map(|name| name.to_string_lossy().into_owned());
                                if let Some(name) = name {
                                    *invocation = serde_json::json!(name);
                                }
                            }
                        }
                    }
                    record["plan_node"] = serde_json::json!(node.id.0);
                    leaves.push(record);
                }
            }
        }
    }
    serde_json::json!({"schema":"ostadix.native-execution-evidence/v1","trace":trace,"admission":admission,"native_leaves":leaves})
}

fn print_tags(out: &mut impl Write, json: bool) -> Result<()> {
    let specs = o_lang::ir::BackendRegistry::global().canonical_specs();
    if json {
        let tags = specs
            .iter()
            .map(|spec| serde_json::json!({"name":spec.name,"aliases":spec.aliases}))
            .collect::<Vec<_>>();
        let report = serde_json::json!({"schema":"ostadix.language-tags/v1",
            "syntax_only":true, "tags":tags});
        writeln!(out, "{report}")?;
    } else {
        writeln!(out, "Registered language tags and aliases")?;
        writeln!(
            out,
            "Use the same tag at both ends, as in python^(1 + 1)_python.\n"
        )?;
        for spec in specs {
            if spec.aliases.is_empty() {
                writeln!(out, "  {}", spec.name)?;
            } else {
                writeln!(out, "  {:<17} {}", spec.name, spec.aliases.join(", "))?;
            }
        }
        writeln!(
            out,
            "\nThis lists syntax only. Use o doctor to inspect the installation."
        )?;
    }
    Ok(())
}

fn print_usage(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "Usage:")?;
    writeln!(out, "  O <input.O> [backends_dir]")?;
    writeln!(
        out,
        "  O [--check] --stdin                  # read one UTF-8 O program through EOF"
    )?;
    writeln!(out, "  O --repl [backends_dir]")?;
    writeln!(
        out,
        "  O --eval '<expr>' | -e '<expr>'      # evaluate an inline O expression"
    )?;
    writeln!(
        out,
        "  O --json <input.O>                   # machine-readable JSON result/error on stdout"
    )?;
    writeln!(
        out,
        "  O --crossing-evidence <input.O>      # JSON with observed graph adapter boundaries"
    )?;
    writeln!(out, "  O --morphism-contract python-plain-data-lossless <input.O> # enforce native Python crossings")?;
    writeln!(
        out,
        "  O --check <input.O>                  # parse-only validation (combine with --json)"
    )?;
    writeln!(
        out,
        "  O --quiet <input.O>                  # no progress spinner on stderr"
    )?;
    writeln!(
        out,
        "  O --backend-grant NAME=LANG[:RIGHT,...] <input.O> [backends_dir]  # compatibility"
    )?;
    writeln!(
        out,
        "  O --executor serial|graph <input.O> [backends_dir]  # select execution engine (default: graph)"
    )?;
    writeln!(
        out,
        "  O --workers N <input.O> [backends_dir]        # override graph local-worker pool capacity"
    )?;
    writeln!(
        out,
        "  O --require-source-sha256 HEX --require-execution-intent-sha256 HEX <input.O> [backends_dir]"
    )?;
    writeln!(out, "  O --help")?;
    writeln!(out, "  O --version | O version")?;
    writeln!(out, "  O version --json")?;
    writeln!(out)?;
    writeln!(
        out,
        "  O --tags [--json]                  # list registered language tags and aliases"
    )?;
    writeln!(out)?;
    writeln!(out, "Runs a .O file or starts the interactive REPL.")?;
    writeln!(
        out,
        "With no arguments in an interactive terminal, O starts the REPL. Backend grants are optional compatibility hooks; shim backends have default host authority."
    )?;
    Ok(())
}

fn print_version_if_requested(args: &VecDeque<String>) -> Result<bool> {
    let arguments = args.iter().map(String::as_str).collect::<Vec<_>>();
    match arguments.as_slice() {
        ["--version"] | ["version"] => {
            println!("O {}", env!("CARGO_PKG_VERSION"));
            Ok(true)
        }
        ["version", "--json"] => {
            println!(
                "{}",
                serde_json::to_string(&o_lang::version::OstadixVersionReportV1::current())
                    .context("failed to serialize Ostadix version report")?
            );
            Ok(true)
        }
        ["--version", ..] => {
            bail!("--version does not accept additional arguments")
        }
        ["version", ..] => {
            bail!("usage: O version [--json]")
        }
        _ => Ok(false),
    }
}

fn resolve_shim_dir(explicit: Option<PathBuf>) -> Result<(PathBuf, Option<ExtractedShims>)> {
    if let Some(path) = explicit {
        return Ok((path, None));
    }

    if let Some(path) = o_lang::cli_paths::configured_shim_dir() {
        return Ok((path, None));
    }

    let extracted = o_lang::shims::extract_bundled_shims("o_shims")
        .context("failed to extract bundled backend shims")?;
    Ok((extracted.path().to_path_buf(), Some(extracted)))
}

// ─── REPL ─────────────────────────────────────────────────────────────────────

fn run_repl(
    shim_dir: PathBuf,
    backends: HashSet<String>,
    backend_grants: &[String],
    local_workers: Option<usize>,
    morphism_contract: Option<o_lang::backend_morphism::BackendCrossingContractV1>,
) -> Result<()> {
    let color = io::stderr().is_terminal();
    // A person at a terminal gets eager blocks. Piped input keeps whole ones
    // unless it says `:eager on`, so a script's output does not change. A
    // morphism contract checks whole blocks only.
    let eager_allowed = morphism_contract.is_none();
    let mut eager = eager_allowed && io::stdin().is_terminal();
    let mut eager_blocks = 0;
    let mut last_block: Option<eager_block::Block> = None;
    let mut evaluator = Evaluator::new(shim_dir).with_registered_backends(backends.clone());
    if let Some(contract) = morphism_contract {
        evaluator = evaluator.with_morphism_contract(contract);
    }
    if let Some(workers) = local_workers {
        evaluator = evaluator.with_local_worker_parallelism(workers);
    }
    let mut scope: HashMap<String, OValue> = HashMap::new();
    for grant in backend_grants {
        evaluator.install_backend_grant(grant, &mut scope)?;
    }
    let host_scope = scope.clone();

    if color {
        eprintln!(
            "\x1b[1m\x1b[34m  O ◦ lang\x1b[0m \x1b[2mREPL\x1b[0m  \
             \x1b[90m:q quit  :r reset  :c clear  :scope vars  :? help\x1b[0m"
        );
    } else {
        eprintln!("O · lang REPL  :q quit  :r reset  :c clear  :scope vars  :? help");
    }
    eprintln!();

    // Set up rustyline editor with history
    let mut rl = DefaultEditor::new()?;
    let history_path = std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".o_history"));
    if let Some(ref p) = history_path {
        let _ = rl.load_history(p);
    }

    let mut buf = String::new(); // accumulated multi-line input
    let mut cont = false; // in a continuation (unclosed expression)

    loop {
        let prompt = if cont { "  ... " } else { "O> " };

        match rl.readline(prompt) {
            Err(ReadlineError::Interrupted) => {
                // Ctrl+C — cancel current input, return to fresh prompt
                eprintln!("{}", if color { "\x1b[90m^C\x1b[0m" } else { "^C" });
                buf.clear();
                cont = false;
                continue;
            }
            Err(ReadlineError::Eof) => break, // Ctrl+D
            Err(e) => return Err(e.into()),
            Ok(line) => {
                let trimmed = line.trim();

                // Top-level commands — only at a fresh prompt (not mid-continuation)
                if !cont {
                    match trimmed {
                        ":q" | ":quit" | "exit" | "quit" => break,

                        ":r" | ":reset" => {
                            scope = host_scope.clone();
                            eprintln!(
                                "{}",
                                if color {
                                    "\x1b[90m  [scope cleared]\x1b[0m"
                                } else {
                                    "  [scope cleared]"
                                }
                            );
                            continue;
                        }

                        ":c" | ":clear" | "clear" => {
                            let _ = rl.clear_screen();
                            continue;
                        }

                        ":scope" | ":vars" => {
                            print_scope(&scope, color);
                            continue;
                        }

                        ":?" | ":help" => {
                            print_repl_help(color);
                            continue;
                        }

                        ":block" => {
                            match &last_block {
                                Some(block) => print!("{}", block.source(&backends)),
                                None => eprintln!("  no eager block yet"),
                            }
                            continue;
                        }

                        ":eager on" if !eager_allowed => {
                            eprintln!("  a morphism contract checks whole blocks only");
                            continue;
                        }

                        ":eager on" | ":eager off" => {
                            eager = trimmed == ":eager on";
                            eprintln!(
                                "  {}",
                                if eager {
                                    "bash and python blocks run line by line"
                                } else {
                                    "every block runs when you close it"
                                }
                            );
                            continue;
                        }

                        "" => continue,
                        _ => {}
                    }
                    let (command, path) = trimmed
                        .split_once(char::is_whitespace)
                        .unwrap_or((trimmed, ""));
                    if command == ":save" {
                        let path = path.trim();
                        let saved = match &last_block {
                            Some(block) => block.save(path, &backends),
                            None => Err(anyhow::anyhow!("no eager block yet")),
                        };
                        match saved {
                            Ok(()) => eprintln!("  saved the last block to {path}"),
                            Err(error) => eprintln!("  {error:#}"),
                        }
                        continue;
                    }
                    let opener = eager
                        .then(|| eager_block::Opener::parse(trimmed, &backends))
                        .flatten();
                    if opener
                        .as_ref()
                        .is_some_and(|opener| opener.waits_unexpectedly())
                    {
                        eprintln!(
                            "  this block runs when you close it; bash and python blocks run line by line"
                        );
                    }
                    if let Some(opener) = opener.filter(|opener| opener.runs_eagerly()) {
                        let _ = rl.add_history_entry(trimmed);
                        let repl = eager_block::Repl {
                            editor: &mut rl,
                            evaluator: &mut evaluator,
                            scope: &mut scope,
                            backends: &backends,
                            color,
                        };
                        eager_blocks += 1;
                        match eager_block::run(opener, eager_blocks, repl) {
                            Ok(block) => last_block = Some(block),
                            Err(error) => {
                                eprintln!("{}", o_lang::cli_diagnostics::render_error("O", &error))
                            }
                        }
                        continue;
                    }
                }

                if !buf.is_empty() {
                    buf.push('\n');
                }
                // Indentation is syntax inside a block, so only the first line
                // of an expression loses its own.
                buf.push_str(if cont { &line } else { trimmed });

                if buf.trim().is_empty() {
                    buf.clear();
                    cont = false;
                    continue;
                }

                let mut parser = Parser::new(&buf, &backends);
                match parser.parse() {
                    Ok(nodes) if nodes.is_empty() => {
                        buf.clear();
                        cont = false;
                    }
                    Ok(nodes) => {
                        // Add the complete (possibly multi-line) expression to history
                        let _ = rl.add_history_entry(&buf);

                        let t0 = Instant::now();
                        let evaluation = evaluator.eval_document_with_scope(nodes, &mut scope);
                        show_lossy_crossings(&evaluator);
                        match evaluation {
                            Ok(value) => {
                                // A closed stdout ends the session the way
                                // Ctrl+D does, so history is still saved.
                                if let Err(error) = print_repl_result(&value) {
                                    if error.kind() != io::ErrorKind::BrokenPipe {
                                        eprintln!("error: failed to write the result: {error}");
                                    }
                                    break;
                                }
                                if color {
                                    let elapsed = t0.elapsed();
                                    if elapsed.as_millis() < 1000 {
                                        eprintln!("\x1b[2m  {} ms\x1b[0m", elapsed.as_millis());
                                    } else {
                                        eprintln!("\x1b[2m  {:.2} s\x1b[0m", elapsed.as_secs_f64());
                                    }
                                }
                            }
                            Err(error) => eprintln!(
                                "{}",
                                o_lang::cli_diagnostics::render_o_error(
                                    "O",
                                    &error,
                                    "<repl>",
                                    &buf,
                                    "eval",
                                    Some(&evaluator)
                                )
                            ),
                        }
                        buf.clear();
                        cont = false;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("Unclosed expression") {
                            // Add each partial line to history separately so
                            // the user can recall individual lines if needed.
                            let _ = rl.add_history_entry(trimmed);
                            cont = true;
                        } else {
                            eprintln!(
                                "{}",
                                o_lang::cli_diagnostics::render_o_error(
                                    "O", &e, "<repl>", &buf, "parse", None
                                )
                            );
                            buf.clear();
                            cont = false;
                        }
                    }
                }
            }
        }
    }

    if let Some(ref p) = history_path {
        let _ = rl.save_history(p);
    }

    eprintln!(
        "{}",
        if color {
            "\x1b[90m  bye\x1b[0m"
        } else {
            "  bye"
        }
    );
    Ok(())
}

fn print_scope(scope: &HashMap<String, OValue>, color: bool) {
    if scope.is_empty() {
        eprintln!(
            "{}",
            if color {
                "\x1b[90m  (no bindings)\x1b[0m"
            } else {
                "  (no bindings)"
            }
        );
        return;
    }
    let mut names: Vec<_> = scope.keys().collect();
    names.sort();
    if color {
        eprintln!(
            "\x1b[2m  {} binding{}:\x1b[0m",
            names.len(),
            if names.len() == 1 { "" } else { "s" }
        );
    }
    for name in names {
        let val = &scope[name];
        let preview = preview_value(val, color);
        let badge = if color {
            format!("\x1b[90m[{}]\x1b[0m", val.type_name())
        } else {
            format!("[{}]", val.type_name())
        };
        if color {
            eprintln!("  \x1b[35m${name}\x1b[0m = {preview}  {badge}");
        } else {
            eprintln!("  ${name} = {preview}  {badge}");
        }
    }
}

fn preview_value(val: &OValue, color: bool) -> String {
    let full = o_lang::intent::format_ordinary_value(val, color, 0);
    // Flatten newlines and cap at 60 chars for inline display
    let flat: String = full
        .chars()
        .map(|c| if c == '\n' { ' ' } else { c })
        .take(60)
        .collect();
    if full.len() > 60 {
        format!("{flat}…")
    } else {
        flat
    }
}

fn print_repl_help(color: bool) {
    let h = if color { "\x1b[1m" } else { "" };
    let r = if color { "\x1b[0m" } else { "" };
    let d = if color { "\x1b[90m" } else { "" };
    eprintln!();
    eprintln!("  {h}:q{r} / {h}:quit{r}   {d}exit the REPL{r}");
    eprintln!("  {h}:r{r} / {h}:reset{r}  {d}clear all let-bindings from scope{r}");
    eprintln!("  {h}:c{r} / {h}:clear{r} / {h}clear{r}  {d}clear the screen{r}");
    eprintln!("  {h}:?{r} / {h}:help{r}   {d}show this message{r}");
    eprintln!();
    eprintln!("  {d}bash^( or python^( alone on a line opens an eager block. Each line{r}");
    eprintln!(
        "  {d}runs as you enter it, until the closer ({r}{h}:?{r}{d} in there lists more):{r}"
    );
    eprintln!();
    eprintln!("  {h}python^({r}");
    eprintln!("  {h}2 + 2{r}");
    eprintln!("  {h})_python{r}");
    eprintln!();
    eprintln!("  {d}O^( and every other block run when they close. The prompt is `...`{r}");
    eprintln!("  {d}until then.{r}");
    eprintln!();
    eprintln!("  {h}:block{r}        {d}show the last eager block with what each line did{r}");
    eprintln!("  {h}:save FILE.O{r}  {d}write that to a new file{r}");
    eprintln!("  {h}:eager off{r}    {d}make bash and python wait too; {r}{h}:eager on{r}{d} undoes it{r}");
    eprintln!();
}

// ─── Value display ────────────────────────────────────────────────────────────

/// Print an OValue to stdout with ANSI color when the terminal supports it.
/// Strings and HTML are emitted raw. Structured values get a dim type badge.
fn print_result(value: &OValue) {
    let color = io::stdout().is_terminal();
    let bytes = o_lang::intent::render_ordinary_value_stdout_with_color(value, color);
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&bytes)
        .expect("failed to write evaluator result");
    // stdout is line buffered and text has no final newline, so without this
    // the result would reach a terminal after the elapsed time on stderr. The
    // bytes are unchanged, and a failure here is ignored like the flush at exit.
    let _ = stdout.flush();
}

/// Print one REPL result on a line of its own. Text and HTML render without a
/// final newline so script output stays byte-exact; in the REPL that left the
/// result in stdout's buffer until a later result printed a newline, so it
/// appeared late and joined to the next one. On a terminal an empty result
/// prints a dim `""` instead of nothing; elsewhere it prints an empty line, as
/// a text result of one newline also does, so piped output has no escape codes.
fn print_repl_result(value: &OValue) -> io::Result<()> {
    let color = io::stdout().is_terminal();
    let mut bytes = o_lang::intent::render_ordinary_value_stdout_with_color(value, color);
    if bytes.is_empty() && color {
        bytes = b"\x1b[2m\"\"\x1b[0m".to_vec();
    }
    if !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&bytes)?;
    stdout.flush()
}

// ─── Shared backend list ──────────────────────────────────────────────────────

fn registered_backends() -> HashSet<String> {
    // Single source of truth: the central BackendRegistry owns the set of
    // accepted parser tags (canonical names plus aliases).
    o_lang::ir::BackendRegistry::global().registered_backend_tags()
}
