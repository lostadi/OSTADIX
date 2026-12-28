use super::*;

const HELLO: &str = "let who = text^(Lee)_text\ntext^(Hello, $who!)_text";
const SUM: &str="module math; fn main() -> u64 { let mut i: u64 = 1; let mut s: u64 = 0; while i <= 10 { s += i; i += 1; } return s; }";

#[test]
fn inline_documents() {
    assert_eq!(run(HELLO, 0).unwrap(), "Hello, Lee!");
    assert_eq!(
        run("html^(<b>text^(<&>)_text</b>)_html", 0).unwrap(),
        "<b>&lt;&amp;&gt;</b>"
    );
    assert_eq!(
        run(
            "let title = text^(O-core)_text\nmarkdown^(# $title)_markdown",
            0
        )
        .unwrap(),
        "# O-core"
    );
    assert_eq!(run(r"latex^(\alpha)_latex", 0).unwrap(), r"\alpha");
}

#[test]
fn no_ambient_authority_or_dynamic_execution() {
    for s in [
        "bash^(true)_bash",
        "text^(markdown^(python^(2)_python)_markdown)_text",
        "let name = text^(test)_text\ntext^($!name)_text",
        "text[1]^(x)_text[1]",
        "text{lazy}^(x)_text{lazy}",
        "current_system()",
        "text^($missing)_text",
        "text^(unclosed",
        "sql^(SELECT 1)_sql",
    ] {
        assert!(run(s, 0).is_err(), "accepted {s}");
    }
}

#[test]
fn input_and_expansion_limits() {
    let mut s = "let a0 = text^(12345678)_text\n".to_string();
    for i in 0..18 {
        s += &format!("let a{} = text^($a{i}$a{i})_text\n", i + 1);
    }
    assert!(run(&s, 0).unwrap_err().contains("expansion budget"));
    assert!(bridge(&vec![b' '; MAX_INPUT + 1], 0).is_err());
    assert!(bridge(&[255], 0).is_err());
    let mut nested = String::from("module test; fn main() -> bool { return ");
    nested += &"!".repeat(200);
    nested += "true; }";
    assert!(run(&nested, 2).unwrap_err().contains("budget"));
}

#[test]
fn compiler_and_loop() {
    let asm = run(SUM, 1).unwrap();
    assert!(
        asm.contains("main") && asm.contains("add") && asm.contains("ret"),
        "{asm}"
    );
    assert_eq!(run(SUM, 2).unwrap(), "55");
    assert!(run("module math; fn main() -> u64 { return false; }", 1).is_err());
}

#[test]
fn calls_control_flow_and_arithmetic() {
    for (program, expected) in [
        (
            "fn sq(x:u64)->u64 {return x*x;} fn main()->u64{return sq(7)+sq(9);}",
            "130",
        ),
        ("fn main()->i64 {return (-45 / 6) + (-45 % 6);}", "-10"),
        ("fn main()->u8 {let a:u8 = 255; return a + 1;}", "0"),
        (
            "fn main()->bool {let x:i64 = -5;return (x < 1) && (x != 0);}",
            "true",
        ),
        (
            "fn main()->u64 {let x:u64 = 42; if x == 42 {return 1;} return 2;}",
            "1",
        ),
        (
            "fn main()->u64 {let x:u64 = 7;return ((x << 1) ^ 4) & 15;}",
            "10",
        ),
    ] {
        let p = format!("module test; {program}");
        assert_eq!(
            run(&p, 2).unwrap_or_else(|err| panic!("{err} for {p}")),
            expected
        );
    }
}

#[test]
fn traps_go_to_error() {
    for (program, reason) in [
        ("fn other()->u64 {return 42;}", "main"),
        ("fn main(x:u64)->u64 {return x;}", "parameters"),
        (
            "fn main()->u64 {let z:u64=0;return 7/z;}",
            "Division by zero",
        ),
        ("fn main()->u64 {return main();}", "depth"),
        ("fn main()->u64 {while true {} return 0;}", "step limit"),
        (
            "extern \"C\" fn getpid()->i64; fn main()->i64{return getpid();}",
            "scalar",
        ),
        ("unsafe fn main()->u64 {return 0;}", "scalar"),
    ] {
        let p = format!("module test; {program}");
        let err = run(&p, 2).unwrap_err();
        assert!(err.contains(reason), "{err}: expected {reason} for {p}");
    }
}

#[test]
fn bridge_protocol() {
    // SAFETY: every input is owned during the call. Returned strings are
    // copied before the single release.
    unsafe {
        for (src, mode, reply) in [
            (HELLO, 0, "OK\nHello, Lee!"),
            (SUM, 2, "OK\n55"),
            ("x", -1, "ERR\nUnknown execution mode."),
        ] {
            let source = CString::new(src).unwrap();
            let ptr = ostadix_run(source.as_ptr(), mode);
            let response = CStr::from_ptr(ptr).to_str().unwrap().to_owned();
            ostadix_free(ptr);
            assert_eq!(response, reply);
        }
        let ptr = ostadix_run(std::ptr::null(), 0);
        assert!(CStr::from_ptr(ptr).to_bytes().starts_with(b"ERR\n"));
        ostadix_free(ptr);
        ostadix_free(std::ptr::null_mut());
    }
}
#[test]
fn guest_values_stay_in_the_document() {
    assert_eq!(run("javascript^(1+2)_javascript", 0).unwrap(), "3");
    assert_eq!(
        run("text^(Answer: js^(6*7)_js)_text", 0).unwrap(),
        "Answer: 42"
    );
    assert!(run("js^('bash^(no)_bash')_js", 0).is_err());
    assert_eq!(run("3**4", 3).unwrap(), "81");
}

#[test]
fn wrapped_document() {
    assert_eq!(
        run("O^(\nlet x = js^(6*7)_js\ntext^(value=$x)_text\n)_O", 0).unwrap(),
        "value=42"
    );
    assert!(run("O^(bash^(true)_bash)_O", 0).is_err());
    assert!(run("O^(text^(python^(true)_python)_text)_O", 0).is_err());
}
