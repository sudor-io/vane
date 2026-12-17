//! Terminal styling for the Vane CLI.
//!
//! The banner is a handcrafted, 15-row ASCII rendition of the official Vane
//! logo: the folded V emblem with its negative-space slit, the crimson
//! paper-plane arrow above it, and the custom lowercase `vane` wordmark.
//!
//! ANSI true-colour output uses the Vane palette: exact crimson `#C7122B`
//! for the arrow and bright white `#F5F5F7` for the dark parts of the mark
//! (inverted for dark terminals). Colour can be disabled with `--color never`,
//! `NO_COLOR`, or a dumb/non-terminal stream; the banner itself is written to
//! stderr only when stderr is a terminal, keeping stdout and JSON output clean.

use std::env;
use std::io::{self, Write};

use clap::ValueEnum;

/// Bright white for the dark portions of the original logo (dark terminals).
const BODY: &str = "\x1b[1;38;2;245;245;247m";
/// Exact Vane crimson `#C7122B` for the paper-plane arrow.
const ACCENT: &str = "\x1b[1;38;2;199;18;43m";
/// Muted grey for the tagline and version.
const DIM: &str = "\x1b[2;38;2;150;155;165m";
const RESET: &str = "\x1b[0m";

/// The crimson cell ranges in each logo row (ASCII byte columns, end
/// exclusive). Only the paper-plane arrow and its tail use the accent colour.
const RED_SPANS: [Option<(usize, usize)>; 15] = [
    Some((26, 28)),
    Some((20, 28)),
    Some((15, 26)),
    Some((13, 25)),
    Some((19, 23)),
    Some((19, 22)),
    Some((19, 21)),
    None,
    None,
    None,
    None,
    None,
    None,
    None,
    None,
];

/// The 15-row ASCII rendition of the official Vane logo, without styling.
pub const LOGO_LINES: [&str; 15] = [
    r"                          __",
    r"                    ___@@@#^",
    r"               __@@@@@@@@#",
    r"   ________  ^**###@@@@@* _______",
    r"   #@@@@@@@@       @@@#  @@@@@@#",
    r"     #@@@@@@@_     @@# _@@@@@@*  #@@@_      _@@@# @@@@@@@@@@@_   _@@@@@@@@@@@_  _@@@@@@@@@@@_",
    r"      *@@@@@@@_    #^ @@@@@@#     #@@@_    _@@@@ /#########@@@# #@@@######@@@@ _@@@#######@@@@",
    r"        #@@@@@@_    _@@@@@@#       #@@@_   @@@@   _________#@@# @@@#      |@@@ |@@@_______@@@@",
    r"         #@@@@@@\  @@@@@@##         #@@@_ #@@@  _@@@@@@@@@@@@@# @@@#      |@@@ |@@@@@@@@@@@@@@",
    r"          #@@@@@@  @@@@@#            #@@@#@@@^  @@@#       #@@# @@@#      |@@@ |@@@",
    r"            #@@@@ @@@@@#              @@@@@@^   #@@@@@@@@@@@@@# @@@#      |@@@ ^@@@@@@@@@@@@@#",
    r"             *@@@ @@@#                 ####^     *############# ####      *###   *###########",
    r"              +@@@@@+",
    r"                #@#",
    r"                 ^",
];

/// Plain logo plus tagline/version, used for `--help` and monochrome output.
pub const LOGO_PLAIN: &str = concat!(
    r"                          __",
    "\n",
    r"                    ___@@@#^",
    "\n",
    r"               __@@@@@@@@#",
    "\n",
    r"   ________  ^**###@@@@@* _______",
    "\n",
    r"   #@@@@@@@@       @@@#  @@@@@@#",
    "\n",
    r"     #@@@@@@@_     @@# _@@@@@@*  #@@@_      _@@@# @@@@@@@@@@@_   _@@@@@@@@@@@_  _@@@@@@@@@@@_",
    "\n",
    r"      *@@@@@@@_    #^ @@@@@@#     #@@@_    _@@@@ /#########@@@# #@@@######@@@@ _@@@#######@@@@",
    "\n",
    r"        #@@@@@@_    _@@@@@@#       #@@@_   @@@@   _________#@@# @@@#      |@@@ |@@@_______@@@@",
    "\n",
    r"         #@@@@@@\  @@@@@@##         #@@@_ #@@@  _@@@@@@@@@@@@@# @@@#      |@@@ |@@@@@@@@@@@@@@",
    "\n",
    r"          #@@@@@@  @@@@@#            #@@@#@@@^  @@@#       #@@# @@@#      |@@@ |@@@",
    "\n",
    r"            #@@@@ @@@@@#              @@@@@@^   #@@@@@@@@@@@@@# @@@#      |@@@ ^@@@@@@@@@@@@@#",
    "\n",
    r"             *@@@ @@@#                 ####^     *############# ####      *###   *###########",
    "\n",
    r"              +@@@@@+",
    "\n",
    r"                #@#",
    "\n",
    r"                 ^",
    "\n",
    "  web application security assessment  v",
    env!("CARGO_PKG_VERSION"),
    "\n  use only on systems you are authorized to test",
);

/// When to emit ANSI true-colour output for the terminal banner.
#[derive(Copy, Clone, Debug, Default, ValueEnum)]
pub enum ColorWhen {
    /// Colour when stderr is a terminal, `NO_COLOR` is unset, and `TERM` is not `dumb`.
    #[default]
    Auto,
    /// Always emit ANSI true colour (for example when piping the banner to a pager).
    Always,
    /// Never emit ANSI escapes; print the monochrome ASCII banner.
    Never,
}

impl ColorWhen {
    /// Resolve whether ANSI colour should be emitted for the banner.
    pub fn colors_enabled(self, terminal: bool) -> bool {
        match self {
            Self::Auto => {
                terminal
                    && env::var_os("NO_COLOR").is_none()
                    && !matches!(env::var("TERM").ok().as_deref(), Some("dumb"))
            }
            Self::Always => true,
            Self::Never => false,
        }
    }
}

/// Write the Vane ASCII logo banner and tagline to `w`.
pub fn banner(w: &mut impl Write, color: bool) -> io::Result<()> {
    writeln!(w)?;
    if !color {
        writeln!(w, "{LOGO_PLAIN}")?;
        writeln!(w)?;
        return Ok(());
    }

    for (row, line) in LOGO_LINES.iter().enumerate() {
        match RED_SPANS[row] {
            Some((start, end)) => {
                let (prefix, rest) = line.split_at(start);
                let (accent, suffix) = rest.split_at(end - start);
                writeln!(
                    w,
                    "{BODY}{prefix}{RESET}{ACCENT}{accent}{RESET}{BODY}{suffix}{RESET}"
                )?;
            }
            None => writeln!(w, "{BODY}{line}{RESET}")?,
        }
    }
    writeln!(
        w,
        "  {BODY}web application security assessment{RESET}  {DIM}v{}{RESET}",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(
        w,
        "  {DIM}use only on systems you are authorized to test{RESET}"
    )?;
    writeln!(w)?;
    Ok(())
}

/// Remove CSI escape sequences from `text` (used by banner tests).
#[cfg(test)]
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_is_pure_ascii_and_fits_a_terminal() {
        for line in LOGO_PLAIN.lines().chain(LOGO_LINES.iter().copied()) {
            assert!(line.is_ascii(), "non-ASCII logo line: {line:?}");
            assert!(
                line.chars().count() <= 96,
                "logo line exceeds 96 columns: {line:?}"
            );
            assert_eq!(line.trim_end(), line, "trailing whitespace in {line:?}");
        }
        for line in LOGO_LINES {
            assert!(!line.contains('\x1b'));
        }
    }

    #[test]
    fn logo_has_fifteen_rows_and_exact_crimson_accent() {
        assert_eq!(LOGO_LINES.len(), 15);
        assert!(LOGO_PLAIN.contains("web application security assessment"));
        assert!(LOGO_PLAIN.contains(env!("CARGO_PKG_VERSION")));

        let mut colored = Vec::new();
        banner(&mut colored, true).unwrap();
        let colored = String::from_utf8(colored).unwrap();
        assert!(colored.contains("38;2;199;18;43"), "missing #C7122B accent");
        assert!(
            colored.contains("38;2;245;245;247"),
            "missing bright white body colour"
        );
        assert!(!colored.contains("38;2;215;25;32"), "stale red colour");
    }

    #[test]
    fn coloured_banner_strips_to_the_plain_banner() {
        let mut colored = Vec::new();
        banner(&mut colored, true).unwrap();
        let colored = String::from_utf8(colored).unwrap();

        let mut plain = Vec::new();
        banner(&mut plain, false).unwrap();
        let plain = String::from_utf8(plain).unwrap();
        assert_eq!(strip_ansi(&colored), plain);
        assert!(!plain.contains('\x1b'));
        assert!(plain.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn color_never_and_no_color_disable_ansi() {
        assert!(!ColorWhen::Never.colors_enabled(true));
        assert!(ColorWhen::Always.colors_enabled(false));
        // `Auto` is terminal-gated and honours NO_COLOR / TERM=dumb at runtime.
        let expected_auto = env::var_os("NO_COLOR").is_none()
            && !matches!(env::var("TERM").ok().as_deref(), Some("dumb"));
        assert_eq!(ColorWhen::Auto.colors_enabled(true), expected_auto);
        assert!(!ColorWhen::Auto.colors_enabled(false));
    }
}
