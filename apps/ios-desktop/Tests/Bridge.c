#include "../Desktop/Bridge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void expect(const char *source, int mode, const char *expected, int prefix) {
    char *message = ostadix_run(source, mode);
    if (!message || (prefix ? strncmp(message, expected, strlen(expected)) : strcmp(message, expected))) {
        fprintf(stderr, "Bridge mode %d received %s\n", mode, message ? message : "(null)");
        exit(2);
    }
    ostadix_free(message);
}

int main(void) {
    const char *sample = "module math; fn main() -> u64 { let mut i: u64 = 1; let mut s: u64 = 0;"
                         " while i <= 10 { s += i; i += 1; } return s; }";
    ostadix_free(NULL);
    expect(NULL, 0, "ERR\n", 1);
    expect("\x80", 0, "ERR\n", 1);
    expect("42", -1, "ERR\n", 1);
    expect("let who = text^(Lee)_text\ntext^(Hello, $who!)_text", 0, "OK\nHello, Lee!", 0);
    expect("let total = javascript^(6*7)_javascript\nhtml^(<b>$total</b>)_html", 0, "OK\n<b>42</b>", 0);
    expect("let x = js^(1+2)_js\ntext^($x)_text", 0, "OK\n3", 0);
    expect(sample, 1, "OK\n.file", 1);
    expect(sample, 2, "OK\n55", 0);
    expect("[1,2,3].map(x=>x*x)", 3, "OK\n[1,4,9]", 0);
    expect("text^(bash^(true)_bash)_text", 0, "ERR\n", 1);
    expect("module x; fn main()->u64 { while true {} return 7; }", 2, "ERR\n", 1);
    expect("for(;;){}", 3, "ERR\n", 1);
    expect("6 * 7", 3, "OK\n42", 0);
    expect("let a = javascript^([1,2,3])_javascript\n"
           "javascript^($a.map(x => x*x))_javascript", 4, "OK\n[1,4,9]\n\nWASM32", 1);
    expect("text^(bash^(true)_bash)_text", 4, "ERR\n", 1);
    expect("javascript^($missing)_javascript", 4, "ERR\n", 1);
    expect("text^(after errors)_text", 4, "OK\nafter errors\n\nWASM32", 1);
    puts("C bridge checks passed");
    return 0;
}
