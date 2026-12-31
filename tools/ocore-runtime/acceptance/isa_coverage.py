#!/usr/bin/env python3
"""Fail closed on missing ISA declarations; this does not admit executions.

Compare the checkout's restricted target declaration with the pinned compiler's
--list-targets. Agreement does not establish that the tool was built from this
checkout. Exact ABI/profile/case inventory, artifact admission, guarded execution
and semantic comparison evidence require separate acceptance stages.
"""

import itertools
import re


class CoverageError(ValueError):
    pass


def require(value, message):
    if not value:
        raise CoverageError(message)


def identifiers(values, label):
    require(isinstance(values, list) and all(isinstance(v, str) and v for v in values),
            label + " must be an explicit string list")
    require(len(values) == len(set(values)), label + " contains duplicates")
    return set(values)


def validate_catalog(catalog):
    require(isinstance(catalog, dict) and set(catalog) == {"schema", "scope", "targets"},
            "catalog fields differ")
    require(catalog["schema"] == "ocore-target-catalog-v1" and
            catalog["scope"] == "canonical-target-declarations-only", "catalog schema/scope differs")
    require(isinstance(catalog["targets"], list) and catalog["targets"], "canonical catalog cannot be empty")
    seen = {field: set() for field in ["id", "architecture", "target", "assembler_triple", "aliases"]}
    for row in catalog["targets"]:
        require(isinstance(row, dict) and set(row) == set(seen), "canonical target fields differ")
        for field in ["id", "architecture", "target", "assembler_triple"]:
            value = row[field]
            require(isinstance(value, str) and value and value not in seen[field],
                    "empty or duplicate canonical " + field)
            seen[field].add(value)
        aliases = identifiers(row["aliases"], "target aliases")
        require({row["target"], row["assembler_triple"]} <= aliases, "canonical aliases omit name/triple")
        require(not aliases & seen["aliases"], "ambiguous target aliases")
        seen["aliases"].update(aliases)
    require(not seen["architecture"] & seen["aliases"], "architecture name also used as a target alias")
    return seen["id"]


def registry_catalog(source):
    """Parse the one literal define_targets! block, refusing unknown syntax.

    This checks declarations only. It cannot evaluate Rust expressions, expand
    macros or establish the set of compiled code paths.
    """
    calls = list(re.finditer(r"^[ \t]*define_targets\s*!", source, re.M))
    require(len(calls) == 1, "expected exactly one canonical define_targets! invocation")
    # Only a literal invocation is supported. Do not extract a stale block
    # from a comment/string, or overlook a second, differently spelled call.
    prefix = re.sub(r"//[^\n]*", "", source[:calls[0].start()])
    prefix = re.sub(r"\bmacro_rules\s*!\s*define_targets\b", "", prefix, count=1)
    require('"' not in prefix and "/*" not in prefix and
            not re.search(r"\bdefine_targets\b", prefix + "\n" + source[calls[0].end():]),
            "ambiguous registry invocation or unsupported source syntax")
    declaration = source[calls[0].end():].lstrip()
    require(declaration.startswith("{"), "unrecognized registry opening")
    row = re.compile(r'''([A-Za-z_][A-Za-z_0-9]*)\s*\{\s*
        id:\s*"([^"\\\s]+)",\s*architecture:\s*"([^"\\\s]+)",\s*
        name:\s*"([^"\\\s]+)",\s*triple:\s*"([^"\\\s]+)",\s*
        aliases:\s*\[\s*((?:"[^"\\\s]+"\s*,\s*)*(?:"[^"\\\s]+"\s*)?)\]\s*
        \}\s*(,?)\s*''', re.X)
    remaining = declaration[1:].lstrip()
    rows, variants = [], set()
    while not remaining.startswith("}"):
        match = row.match(remaining)
        require(match, "unrecognized registry declaration")
        variant, id_, architecture, target, triple, aliases, comma = match.groups()
        require(variant not in variants, "duplicate target variant")
        variants.add(variant)
        rows.append({"id": id_, "architecture": architecture, "target": target,
                     "assembler_triple": triple,
                     "aliases": [target, triple] + re.findall(r'"([^"]+)"', aliases)})
        remaining = remaining[match.end():]
        require(comma or remaining.startswith("}"), "unrecognized registry separator")
    catalog = {"schema": "ocore-target-catalog-v1",
               "scope": "canonical-target-declarations-only", "targets": rows}
    validate_catalog(catalog)
    return catalog


def catalog_differences(source, compiler):
    """Keep both sides of an omission and all changed fields by canonical ID."""
    expected = {row["id"]: row for row in source["targets"]}
    actual = {row["id"]: row for row in compiler["targets"]}
    differences = {}
    for isa in sorted(expected.keys() | actual.keys()):
        if isa not in expected:
            differences[isa] = ["selected compiler ISA absent from source registry"]
        elif isa not in actual:
            differences[isa] = ["source registry ISA absent from selected compiler"]
        else:
            changed = [field for field in expected[isa] if expected[isa][field] != actual[isa][field]]
            if changed:
                differences[isa] = ["source and selected compiler differ on " + field for field in changed]
    return differences


def matrix_coverage(requirements, discovered):
    """A status cell records an obligation. Its value cannot establish support."""
    scope = requirements["scope"]
    inventory = requirements["all_implemented_isa_semantic_equivalence"]["required_isa_set"]
    profiles = identifiers([row["id"] for row in requirements["target_profiles"]], "target profiles")
    minimum = profiles.copy()
    for key in ["mandatory_primary_profiles", "additional_required_expansion_profiles"]:
        minimum.update(identifiers(scope[key], key))
        minimum.update(identifiers(inventory["minimum_" + key], "minimum_" + key))
    policy = requirements["status_policy"]
    statuses = identifiers(policy["allowed_subsequent_statuses"], "subsequent matrix statuses")
    statuses.update(identifiers([policy["initial_status"]], "initial matrix status"))
    matrix = requirements["mechanism_matrix"]
    mechanisms = identifiers([row["id"] for row in matrix], "required mechanisms")
    require(minimum and mechanisms, "required profile/mechanism matrices cannot be empty")
    # A partial column must remain visible even if neither catalog lists it.
    columns = set()
    for row in matrix:
        cells = row.get("status_by_isa")
        if isinstance(cells, dict):
            columns.update(identifiers(list(cells), "matrix columns"))
    required = minimum | columns | discovered
    gaps = {}
    for isa in sorted(required):
        missing = [] if isa in profiles else ["required ISA absent from target_profiles"]
        for row in matrix:
            cells = row.get("status_by_isa")
            if not isinstance(cells, dict) or isa not in cells:
                missing.append("missing mechanism matrix cell: " + row["id"])
            elif not isinstance(cells[isa], str) or cells[isa] not in statuses:
                missing.append("invalid mechanism matrix status: " + row["id"] + " = " + repr(cells[isa]))
        if missing:
            gaps[isa] = missing
    return minimum, required, mechanisms, gaps


def assess_declared_coverage(catalog, requirements, declared):
    """Return bounded omissions, retaining every unsupported required foundation.

    Declared runner/oracle/case presence is not proof that those records execute
    or are independently admitted. Even a complete declaration result cannot
    accept a runtime or qualify all-ISA functional identity.
    """
    implemented = validate_catalog(catalog)
    _, required, mechanisms, matrix_gaps = matrix_coverage(requirements, implemented)
    require(isinstance(declared, dict) and set(declared) == {
        "target_profiles", "guarded_runners", "original_reference_oracles", "mechanism_cases", "owned_pairs"
    }, "coverage declaration fields differ")
    missing = {}
    for field in ["target_profiles", "guarded_runners", "original_reference_oracles"]:
        observed = identifiers(declared[field], field)
        require(not observed - required, "unknown ISA in " + field)
        missing[field] = sorted(required - observed)
    require(isinstance(declared["mechanism_cases"], list), "mechanism cases must be explicit")
    observed = {}
    shared_cases = {mechanism: set() for mechanism in mechanisms}
    for row in declared["mechanism_cases"]:
        require(isinstance(row, dict) and set(row) == {"isa", "mechanism", "cases"},
                "mechanism case fields differ")
        pair = (row["isa"], row["mechanism"])
        require(pair[0] in required and pair[1] in mechanisms and pair not in observed,
                "unknown or duplicate mechanism/ISA declaration")
        cases = identifiers(row["cases"], "mechanism case IDs")
        require(cases, "required mechanism cannot declare zero cases")
        observed[pair] = cases
        if pair[0] in implemented:
            shared_cases[pair[1]].update(cases)
    missing["mechanism_declarations"] = [list(pair) for pair in sorted(
        set(itertools.product(required, mechanisms)) - observed.keys())]
    # Nonempty lists can still omit a case present on another implemented ISA.
    # Agreement cannot detect a case missing from every declaration.
    missing["matching_case_ids"] = [
        [isa, mechanism, case] for (isa, mechanism), cases in sorted(observed.items())
        if isa in implemented for case in sorted(shared_cases[mechanism] - cases)]
    require(isinstance(declared["owned_pairs"], list), "owned pairs must be explicit")
    pairs = set()
    for row in declared["owned_pairs"]:
        values = identifiers(row, "owned pair")
        require(len(values) == 2 and values <= implemented, "owned pair requires two implemented ISAs")
        pair = tuple(sorted(values))
        require(pair not in pairs, "duplicate owned pair")
        pairs.add(pair)
    expected_pairs = set(itertools.combinations(sorted(implemented), 2))
    missing["owned_pairs"] = [list(pair) for pair in sorted(expected_pairs - pairs)]
    missing_foundations = sorted(required - implemented)
    complete = not matrix_gaps and not missing_foundations and not any(missing.values())
    return {
        "schema": "ocore-isa-declared-coverage-v1",
        "scope": "ISA and nonempty mechanism-case declarations only; no exact ABI/case completeness or execution admission",
        "status": "DECLARED_COVERAGE_COMPLETE" if complete else "RED",
        "implemented_isa_ids": sorted(implemented), "required_isa_ids": sorted(required),
        "required_foundations_missing": missing_foundations, "matrix_gaps": matrix_gaps, "missing": missing,
        "catalog_input_admitted": False, "exact_case_inventory_admitted": False,
        "runtime_accepted": False, "native_execution_qualified": False,
        "all_isa_identity_qualified": False,
    }
