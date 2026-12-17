//! CLI coverage for the Vane logo banner, help screen, and terminal-only
//! stderr gating (non-TTY stdout/stderr must stay clean for JSON and MCP).

use std::process::Command;

#[test]
fn help_shows_plain_logo_and_banner_flags() {
    let output = Command::new(env!("CARGO_BIN_EXE_vane"))
        .arg("--help")
        .output()
        .expect("run vane --help");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("___@@@#^"),
        "logo missing from --help:\n{stdout}"
    );
    assert!(stdout.contains("web application security assessment"));
    assert!(stdout.contains("--color"));
    assert!(stdout.contains("--no-banner"));
    assert!(!stdout.contains('\x1b'), "--help must stay monochrome");
}

#[test]
fn non_tty_commands_stay_clean_and_accept_global_flags_after_subcommand() {
    for args in [
        vec!["phases", "light"],
        vec!["phases", "light", "--no-banner"],
        vec!["phases", "light", "--color", "never"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_vane"))
            .args(&args)
            .output()
            .expect("run vane");
        assert!(output.status.success(), "args {args:?} failed");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            !stderr.contains("web application security assessment"),
            "banner leaked to non-TTY stderr for {args:?}: {stderr:?}"
        );
        assert!(
            !stderr.contains('\x1b'),
            "ANSI leaked to stderr for {args:?}"
        );
    }
}
