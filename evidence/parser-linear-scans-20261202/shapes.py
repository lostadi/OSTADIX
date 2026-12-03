"""Input shapes for measuring how the O parser's work grows with input size.

A shape is a context (text before and after) around one unit repeated to a
target byte length. The units and contexts cover every construct the parser
looks for at a byte position, so a scan that restarts at each position shows
up as time growing faster than the input.
"""

UNITS = [
    # identifiers and tags
    "a", "ab ", "a1", "_", "A_", "O", "py", "python", "pythonx", "xpython", "text ",
    # tags followed by the start of an environment or attribute list
    "O{", "O{a", "O{a,", "O{a=", "O{a=b,", "O{ ", "O{}", "O{a}", "O{a}^", "O{a} ",
    "O[", "O[1", "O[1]", "O[1]{", "O[*]{", "py{", "python{x", "python[2]{a",
    # braces and brackets on their own
    "{", "}", "{}", "[", "]", "[1]", "a{", "a}", "a{b}",
    # variables and code splices
    "$", "$a", "$a ", "$a$b", "$!", "$!a ", "$1", "$_",
    # escapes
    "\\", "\\\\", "\\O^(", "\\)_O", "\\$", "\\$a", "\\a", "\\python^(",
    # closers
    ")_", ")_O", ")_python", ")_O ", ")_x", ")", ") ",
    # let bindings
    "let ", "let a", "let a ", "let a =", "let a = ", "let a = b ", "let\n", " let ",
    "let a = text^(v)_text\n", "let a = f($a)\n",
    # comments
    "#", "# x\n", "#\n",
    # calls
    "(", "f(", "f()", "f() ", "f($a) ", "f($a,", "f($a, $b) ", ",", "f(g(", "a(b",
    "f(text^(v)_text) ", "ocore_i64(",
    # opener pieces
    "^", "^(", "O^", "x^(", "O^(", "python^(", "O^()_O", "O^(1)_O ", "text^(v)_text ",
    "python^(1)_python ", "py^(1)_py ", "quote^(a)_quote ", "O{a}^(1)_O{a} ",
    "O[1]^(1)_O[1] ",
    # whitespace and line structure
    " ", "\t", "\n", "\r\n", "a\n", "a \n",
    # digits and punctuation
    "1", "1a", ".", "a.b", "=", "==", "a=b", "-", "'", '"', "a'b\"c",
    # text outside ASCII
    "é", "\U0001F600", "aé", "é ", "é\n", "$aé", "O^(é)_O ",
    "text^(é)_text ",
]

CONTEXTS = [
    ("top", "", ""),
    ("O", "O^(", ")_O"),
    ("O-attr", "O{lazy}^(", ")_O{lazy}"),
    ("python", "python^(", ")_python"),
    ("python-env", "python[3]^(", ")_python[3]"),
    ("quote", "quote^(", ")_quote"),
    ("text", "text^(", ")_text"),
    ("call", "f(", ")"),
    ("let", "let x = ", ""),
    ("let-O", "let x = O^(", ")_O"),
    ("unclosed-O", "O^(", ""),
    ("unclosed-python", "python^(", ""),
    ("after-text", "café ", ""),
    ("O-in-python", "python^(O^(", ")_O)_python"),
]


def build(context, unit, target_bytes):
    """The shape's source at about `target_bytes` bytes."""
    _, before, after = context
    if callable(before):
        return before(target_bytes)
    unit_bytes = unit.encode("utf-8")
    count = max(1, target_bytes // len(unit_bytes))
    return before.encode("utf-8") + unit_bytes * count + after.encode("utf-8")


def all_shapes():
    for context in CONTEXTS:
        for index, unit in enumerate(UNITS):
            yield f"{context[0]}/{index}", context, unit


# Shapes the reviewers added. Text before a `let` at each of 127 nested levels
# makes the list of origins shift once for each level, and a typed expression
# of seven bytes makes the most expressions a source can hold.
LETS_127 = ("lets-127", "x\nlet a = O^(" * 127, ")_O" * 127)
REVIEW_SHAPES = [
    (LETS_127, "$a"),
    (LETS_127, "$a\n"),
    (LETS_127, "$!a "),
    (LETS_127, "f($a) "),
    (CONTEXTS[1], "c^()_c "),
    (CONTEXTS[0], "c^()_c "),
    (CONTEXTS[1], "O^()_O "),
]


def review_shapes():
    for index, (context, unit) in enumerate(REVIEW_SHAPES):
        yield f"review/{index}", context, unit


def reviewer_shapes():
    """The reviewer's own 182 shapes, each built by the reviewer's function."""
    import reviewer_shapes as theirs
    for name, make in theirs.S.items():
        yield f"reviewer/{name}", ("reviewer", make, None), name
