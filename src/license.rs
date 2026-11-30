//! License policy for CI: which licenses a build accepts.
//!
//! A pattern is an SPDX id or a license name, compared case-insensitively,
//! where `*` matches any run of characters (`GPL-*`, `AGPL-*`). Each license
//! an SBOM lists for a component is checked on its own; an SPDX expression
//! (`MIT OR Apache-2.0`, `(A AND B) OR C`) is acceptable when one choice it
//! offers is. An entry that is not a valid expression (`BSD License`, a
//! free-form name) is compared whole. Common names for well-known licenses
//! (`GPLv3`, `Apache 2.0`, `MIT/X11`) and deprecated SPDX ids (`GPL-2.0`,
//! `LGPL-2.0+`, `eCos-2.0`) also match the SPDX id they stand for.

use serde::{Deserialize, Serialize};

use crate::ingest::sbom::SbomComponent;

/// What a build accepts. Empty `allow` means anything not denied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LicensePolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    /// A component with no license data violates the policy.
    pub fail_unknown: bool,
}

/// Declared from least to most specific: when several licenses of one
/// component break the policy, the greatest reason is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseReason {
    /// The SBOM lists no license (with `fail_unknown`).
    Unknown,
    /// A license matched no `allow` pattern.
    NotAllowed,
    /// A license matched a `deny` pattern.
    Denied,
}

impl LicenseReason {
    pub fn as_str(self) -> &'static str {
        match self {
            LicenseReason::Denied => "denied",
            LicenseReason::NotAllowed => "not allowed",
            LicenseReason::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseViolation {
    pub purl: String,
    /// Every license the SBOM lists for the component.
    pub licenses: Vec<String>,
    pub reason: LicenseReason,
    /// Files the SBOM says the component was found in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
}

impl LicenseViolation {
    /// The listed licenses, comma-separated, or `(none)`.
    pub fn license_list(&self) -> String {
        if self.licenses.is_empty() {
            "(none)".to_string()
        } else {
            self.licenses.join(", ")
        }
    }
}

/// Values an SBOM uses when it gives no license (`NONE`, `NOASSERTION`,
/// `unknown`); the component counts as having no license data.
const NO_DATA: [&str; 3] = ["unknown", "noassertion", "none"];

impl LicensePolicy {
    /// True when the policy can never report anything.
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty() && !self.fail_unknown
    }

    /// Why `licenses` (one component's list) breaks the policy, if it does.
    pub fn check(&self, licenses: &[String]) -> Option<LicenseReason> {
        let known: Vec<&str> = licenses
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !NO_DATA.contains(&l.to_ascii_lowercase().as_str()))
            .collect();
        if known.is_empty() {
            return self.fail_unknown.then_some(LicenseReason::Unknown);
        }
        known
            .into_iter()
            .map(parse)
            .filter(|expr| !expr.eval(&|leaf| self.leaf_ok(leaf)))
            .map(|expr| {
                if expr.any(&|leaf| self.denied(leaf)) {
                    LicenseReason::Denied
                } else {
                    LicenseReason::NotAllowed
                }
            })
            .max()
    }

    /// Check every component and list the ones that break the policy.
    pub fn violations(&self, components: &[SbomComponent]) -> Vec<LicenseViolation> {
        if self.is_empty() {
            return Vec::new();
        }
        components
            .iter()
            .filter_map(|c| {
                self.check(&c.licenses).map(|reason| LicenseViolation {
                    purl: c.purl.clone(),
                    licenses: c.licenses.clone(),
                    reason,
                    locations: c.locations.clone(),
                })
            })
            .collect()
    }

    fn leaf_ok(&self, leaf: &Leaf) -> bool {
        !self.denied(leaf) && (self.allow.is_empty() || matches_any(&self.allow, leaf))
    }

    fn denied(&self, leaf: &Leaf) -> bool {
        matches_any(&self.deny, leaf)
    }
}

/// A pattern matches a license with an exception (`Apache-2.0 WITH
/// LLVM-exception`) when it matches the whole text or the license alone: an
/// exception only grants more. Common names and deprecated ids are read as
/// their SPDX id on both sides, in the license and in the pattern
/// (`pattern_forms`).
fn matches_any(patterns: &[String], leaf: &Leaf) -> bool {
    let mut names: Vec<String> = vec![leaf.full.clone(), leaf.base.clone()];
    for n in [&leaf.full, &leaf.base] {
        names.extend(spdx_alias(n).map(String::from));
        names.extend(current_spdx(n));
    }
    // `GPL-2.0 WITH X` is also `GPL-2.0-only WITH X`.
    if let Some(with) = leaf
        .full
        .strip_prefix(leaf.base.as_str())
        .filter(|w| !w.is_empty())
    {
        let current: Vec<String> = current_spdx(&leaf.base)
            .into_iter()
            .filter(|c| !c.contains(" WITH "))
            .map(|c| format!("{c}{with}"))
            .collect();
        names.extend(current);
    }
    patterns.iter().any(|p| {
        pattern_forms(p)
            .iter()
            .any(|f| names.iter().any(|n| glob(f, n)))
    })
}

/// A pattern as written and as its current SPDX id. Unlike a license, a
/// pattern that names an exception is read only with that exception: an
/// allow list naming `GPL-2.0-with-classpath-exception` does not allow plain
/// `GPL-2.0-only`. `X WITH E` is read as each current form of `X` with `E`.
fn pattern_forms(pattern: &str) -> Vec<String> {
    let p = pattern.trim();
    let mut forms = vec![p.to_string()];
    let current = |id: &str| -> Vec<String> {
        let all = current_spdx(id);
        match all.first() {
            Some(full) if full.contains(" WITH ") => vec![full.clone()],
            _ => all,
        }
    };
    match p.split_once(" WITH ") {
        Some((base, exception)) => {
            let bases = spdx_alias(base)
                .map(String::from)
                .into_iter()
                .chain(current(base.trim()));
            forms.extend(bases.map(|b| format!("{b} WITH {}", exception.trim())));
        }
        None => {
            forms.extend(spdx_alias(p).map(String::from));
            forms.extend(current(p));
        }
    }
    forms
}

/// What a deprecated SPDX id is now called: a bare GNU license id
/// (`GPL-2.0`, `LGPL-2.0`, `GFDL-1.3`) is `-only`, one ending in `+` is
/// `-or-later`, and the ids that named a GNU license with an exception
/// (`GPL-2.0-with-classpath-exception`, `eCos-2.0`, `wxWindows`) are that
/// license `WITH` the exception (both the whole expression and the license
/// alone are returned). An id with `+` after `-only` is also `-or-later`.
fn current_spdx(id: &str) -> Vec<String> {
    const GNU: [&str; 4] = ["GPL-", "LGPL-", "AGPL-", "GFDL-"];
    const WITH_EXCEPTION: [(&str, &str); 9] = [
        (
            "gpl-2.0-with-autoconf-exception",
            "GPL-2.0-only WITH Autoconf-exception-2.0",
        ),
        (
            "gpl-2.0-with-bison-exception",
            "GPL-2.0-only WITH Bison-exception-2.2",
        ),
        (
            "gpl-2.0-with-classpath-exception",
            "GPL-2.0-only WITH Classpath-exception-2.0",
        ),
        (
            "gpl-2.0-with-font-exception",
            "GPL-2.0-only WITH Font-exception-2.0",
        ),
        (
            "gpl-2.0-with-gcc-exception",
            "GPL-2.0-only WITH GCC-exception-2.0",
        ),
        (
            "gpl-3.0-with-autoconf-exception",
            "GPL-3.0-only WITH Autoconf-exception-3.0",
        ),
        (
            "gpl-3.0-with-gcc-exception",
            "GPL-3.0-only WITH GCC-exception-3.1",
        ),
        ("ecos-2.0", "GPL-2.0-or-later WITH eCos-exception-2.0"),
        (
            "wxwindows",
            "LGPL-2.0-or-later WITH WxWindows-exception-3.1",
        ),
    ];
    let lower = id.to_ascii_lowercase();
    if let Some((_, now)) = WITH_EXCEPTION.iter().find(|(old, _)| *old == lower) {
        let base = now.split(" WITH ").next().unwrap_or(now);
        return vec![now.to_string(), base.to_string()];
    }
    let upper = id.to_ascii_uppercase();
    if let Some(only) = upper.strip_suffix("-ONLY+") {
        return vec![format!("{only}-or-later")];
    }
    let Some(family) = GNU.iter().find(|f| upper.starts_with(*f)) else {
        return Vec::new();
    };
    let rest = &upper[family.len()..];
    let (version, later) = match rest.strip_suffix('+') {
        Some(v) => (v, true),
        None => (rest, false),
    };
    let is_version = version.split('.').count() == 2
        && version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if !is_version {
        return Vec::new();
    }
    let suffix = if later { "or-later" } else { "only" };
    vec![format!("{family}{version}-{suffix}")]
}

/// The SPDX id a common license name stands for. Names are compared
/// ignoring case, spaces and punctuation, so `GPL v3`, `GPLv3` and
/// `GNU General Public License v3.0` are one name; a PyPI-style name with
/// the short form in parentheses (`... (GPLv3)`) is tried by that form too.
/// A name that could mean several versions (`GPL`, `BSD License`) has none.
fn spdx_alias(name: &str) -> Option<&'static str> {
    let key = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '+')
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let lookup = |k: &str| {
        ALIASES
            .iter()
            .find(|(names, _)| names.contains(&k))
            .map(|(_, id)| *id)
    };
    lookup(&key(name)).or_else(|| {
        let inner = name.rsplit_once('(')?.1.split_once(')')?.0;
        lookup(&key(inner))
    })
}

const ALIASES: &[(&[&str], &str)] = &[
    (&["mit", "mitlicense", "mitx11", "expat"], "MIT"),
    (
        &[
            "apache2",
            "apache20",
            "apachev2",
            "apachelicense2",
            "apachelicense20",
            "apachelicensev2",
            "apachelicenseversion20",
            "apachesoftwarelicense20",
            "asl20",
        ],
        "Apache-2.0",
    ),
    (
        &[
            "gplv2",
            "gpl2",
            "gpl20",
            "gnugplv2",
            "gnugeneralpubliclicensev2",
            "gnugeneralpubliclicensev20",
            "gnugeneralpubliclicenseversion2",
            "gnugeneralpubliclicensev2gplv2",
        ],
        "GPL-2.0-only",
    ),
    (
        &[
            "gplv2+",
            "gpl2+",
            "gpl20+",
            "gnugeneralpubliclicensev2orlater",
            "gnugeneralpubliclicensev2orlatergplv2+",
        ],
        "GPL-2.0-or-later",
    ),
    (
        &[
            "gplv3",
            "gpl3",
            "gpl30",
            "gnugplv3",
            "gnugeneralpubliclicensev3",
            "gnugeneralpubliclicensev30",
            "gnugeneralpubliclicenseversion3",
            "gnugeneralpubliclicensev3gplv3",
        ],
        "GPL-3.0-only",
    ),
    (
        &[
            "gplv3+",
            "gpl3+",
            "gpl30+",
            "gnugeneralpubliclicensev3orlater",
            "gnugeneralpubliclicensev3orlatergplv3+",
        ],
        "GPL-3.0-or-later",
    ),
    (
        &["lgplv21", "lgpl21", "gnulessergeneralpubliclicensev21"],
        "LGPL-2.1-only",
    ),
    (&["lgplv21+", "lgpl21+"], "LGPL-2.1-or-later"),
    (
        &[
            "lgplv3",
            "lgpl3",
            "lgpl30",
            "gnulessergeneralpubliclicensev3",
            "gnulessergeneralpubliclicensev30",
        ],
        "LGPL-3.0-only",
    ),
    (&["lgplv3+", "lgpl3+", "lgpl30+"], "LGPL-3.0-or-later"),
    (
        &[
            "agplv3",
            "agpl3",
            "agpl30",
            "gnuafferogeneralpubliclicensev3",
            "gnuafferogeneralpubliclicensev30",
        ],
        "AGPL-3.0-only",
    ),
    (&["agplv3+", "agpl3+", "agpl30+"], "AGPL-3.0-or-later"),
    (
        &["bsd2clause", "simplifiedbsd", "freebsd", "bsd2"],
        "BSD-2-Clause",
    ),
    (
        &["bsd3clause", "newbsd", "modifiedbsd", "bsd3"],
        "BSD-3-Clause",
    ),
    (&["isc", "isclicense"], "ISC"),
    (&["mpl20", "mpl2", "mozillapubliclicense20"], "MPL-2.0"),
    (&["cc0", "cc010", "cc0publicdomain"], "CC0-1.0"),
    (&["unlicense", "theunlicense"], "Unlicense"),
    (
        &["psf", "psfl", "psf20", "pythonsoftwarefoundationlicense"],
        "PSF-2.0",
    ),
    (&["zlib", "zliblicense"], "Zlib"),
];

/// Case-insensitive match where `*` stands for any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// One license in an expression.
#[derive(Debug, PartialEq, Eq)]
struct Leaf {
    /// `Apache-2.0 WITH LLVM-exception`
    full: String,
    /// `Apache-2.0`
    base: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Expr {
    Leaf(Leaf),
    And(Vec<Expr>),
    Or(Vec<Expr>),
}

impl Expr {
    fn eval(&self, ok: &dyn Fn(&Leaf) -> bool) -> bool {
        match self {
            Expr::Leaf(l) => ok(l),
            Expr::And(xs) => xs.iter().all(|x| x.eval(ok)),
            Expr::Or(xs) => xs.iter().any(|x| x.eval(ok)),
        }
    }

    fn any(&self, f: &dyn Fn(&Leaf) -> bool) -> bool {
        match self {
            Expr::Leaf(l) => f(l),
            Expr::And(xs) | Expr::Or(xs) => xs.iter().any(|x| x.any(f)),
        }
    }
}

/// An SPDX expression, or the whole text as one license when it is not one.
fn parse(text: &str) -> Expr {
    let tokens = tokenize(text);
    let mut pos = 0;
    match parse_or(&tokens, &mut pos) {
        Some(e) if pos == tokens.len() => e,
        _ => Expr::Leaf(Leaf {
            full: text.to_string(),
            base: text.to_string(),
        }),
    }
}

fn tokenize(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for c in text.chars() {
        if c == '(' || c == ')' || c.is_whitespace() {
            if !word.is_empty() {
                out.push(std::mem::take(&mut word));
            }
            if !c.is_whitespace() {
                out.push(c.to_string());
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// SPDX operators are upper case; `or` inside a free-form name is not one.
fn is_op(t: &str) -> bool {
    matches!(t, "AND" | "OR" | "WITH" | "(" | ")")
}

fn parse_or(t: &[String], pos: &mut usize) -> Option<Expr> {
    let mut parts = vec![parse_and(t, pos)?];
    while t.get(*pos).map(String::as_str) == Some("OR") {
        *pos += 1;
        parts.push(parse_and(t, pos)?);
    }
    Some(if parts.len() == 1 {
        parts.remove(0)
    } else {
        Expr::Or(parts)
    })
}

fn parse_and(t: &[String], pos: &mut usize) -> Option<Expr> {
    let mut parts = vec![parse_atom(t, pos)?];
    while t.get(*pos).map(String::as_str) == Some("AND") {
        *pos += 1;
        parts.push(parse_atom(t, pos)?);
    }
    Some(if parts.len() == 1 {
        parts.remove(0)
    } else {
        Expr::And(parts)
    })
}

fn parse_atom(t: &[String], pos: &mut usize) -> Option<Expr> {
    let tok = t.get(*pos)?;
    if tok == "(" {
        *pos += 1;
        let e = parse_or(t, pos)?;
        if t.get(*pos).map(String::as_str) != Some(")") {
            return None;
        }
        *pos += 1;
        return Some(e);
    }
    if is_op(tok) {
        return None;
    }
    *pos += 1;
    let base = tok.clone();
    let full = if t.get(*pos).map(String::as_str) == Some("WITH") {
        let exception = t.get(*pos + 1).filter(|e| !is_op(e))?;
        *pos += 2;
        format!("{base} WITH {exception}")
    } else {
        base.clone()
    };
    Some(Expr::Leaf(Leaf { full, base }))
}

/// Patterns separated by commas or newlines (a multi-line action input).
pub fn split_patterns(s: &str) -> Vec<String> {
    s.split([',', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow: &[&str], deny: &[&str]) -> LicensePolicy {
        LicensePolicy {
            allow: allow.iter().map(|s| s.to_string()).collect(),
            deny: deny.iter().map(|s| s.to_string()).collect(),
            fail_unknown: false,
        }
    }

    fn l(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn glob_matches_case_insensitive_wildcards() {
        assert!(glob("GPL-*", "gpl-3.0-only"));
        assert!(glob("*GPL*", "AGPL-3.0"));
        assert!(glob("MIT", "mit"));
        assert!(!glob("GPL-*", "LGPL-2.1"));
        assert!(!glob("MIT", "MIT-0"));
        assert!(glob("a*b*c", "axxbyyc"));
        assert!(!glob("a*b*c", "axxbyy"));
    }

    #[test]
    fn deny_list_fails_matching_license() {
        let p = policy(&[], &["GPL-*", "AGPL-*"]);
        assert_eq!(p.check(&l(&["GPL-3.0-only"])), Some(LicenseReason::Denied));
        assert_eq!(p.check(&l(&["MIT"])), None);
        assert_eq!(p.check(&l(&["LGPL-2.1-only"])), None);
    }

    #[test]
    fn allow_list_fails_anything_else() {
        let p = policy(&["MIT", "Apache-2.0"], &[]);
        assert_eq!(p.check(&l(&["MIT"])), None);
        assert_eq!(
            p.check(&l(&["BSD-3-Clause"])),
            Some(LicenseReason::NotAllowed)
        );
    }

    #[test]
    fn or_expression_passes_when_one_choice_is_acceptable() {
        let p = policy(&[], &["GPL-*"]);
        assert_eq!(p.check(&l(&["MIT OR GPL-2.0-only"])), None);
        assert_eq!(
            p.check(&l(&["MIT AND GPL-2.0-only"])),
            Some(LicenseReason::Denied)
        );
        assert_eq!(p.check(&l(&["(MIT AND GPL-2.0-only) OR Apache-2.0"])), None);
        let allow = policy(&["Apache-2.0"], &[]);
        assert_eq!(
            allow.check(&l(&["(MIT AND GPL-2.0-only) OR BSD-2-Clause"])),
            Some(LicenseReason::NotAllowed)
        );
    }

    #[test]
    fn exception_matches_whole_or_base() {
        let p = policy(&["Apache-2.0"], &[]);
        assert_eq!(p.check(&l(&["Apache-2.0 WITH LLVM-exception"])), None);
        let exact = policy(&["Apache-2.0 WITH LLVM-exception"], &[]);
        assert_eq!(exact.check(&l(&["Apache-2.0 WITH LLVM-exception"])), None);
        assert_eq!(
            exact.check(&l(&["Apache-2.0"])),
            Some(LicenseReason::NotAllowed)
        );
    }

    #[test]
    fn free_form_name_is_one_license() {
        // Several words in a row: not an SPDX expression, so compared whole.
        let name = "GNU Library or Lesser General Public License (LGPL)";
        assert_eq!(
            policy(&[], &["GNU Library*"]).check(&l(&[name])),
            Some(LicenseReason::Denied)
        );
        assert_eq!(policy(&[], &["LGPL*"]).check(&l(&[name])), None);
    }

    #[test]
    fn every_listed_license_must_pass() {
        let p = policy(&[], &["GPL-*"]);
        assert_eq!(
            p.check(&l(&["MIT", "GPL-3.0-only"])),
            Some(LicenseReason::Denied)
        );
    }

    #[test]
    fn unknown_fails_only_when_asked() {
        let mut p = policy(&["MIT"], &[]);
        assert_eq!(p.check(&[]), None);
        assert_eq!(p.check(&l(&["NOASSERTION"])), None);
        assert_eq!(p.check(&l(&["NONE"])), None);
        p.fail_unknown = true;
        assert_eq!(p.check(&[]), Some(LicenseReason::Unknown));
        assert_eq!(p.check(&l(&["unknown", " "])), Some(LicenseReason::Unknown));
        assert_eq!(p.check(&l(&["NONE"])), Some(LicenseReason::Unknown));
    }

    #[test]
    fn common_names_match_their_spdx_id() {
        let deny = policy(&[], &["GPL-*", "AGPL-*"]);
        for name in [
            "GPLv3",
            "GPL v3",
            "GNU General Public License v3.0",
            "GNU General Public License v3 (GPLv3)",
            "GPLv2+",
            "AGPL v3",
        ] {
            assert_eq!(
                deny.check(&l(&[name])),
                Some(LicenseReason::Denied),
                "{name}"
            );
        }
        let allow = policy(&["MIT", "Apache-2.0"], &[]);
        for name in [
            "Apache 2.0",
            "MIT/X11",
            "MIT License",
            "Apache License, Version 2.0",
        ] {
            assert_eq!(allow.check(&l(&[name])), None, "{name}");
        }
        // A name that could mean several versions stays as written.
        assert_eq!(policy(&[], &["GPL-*"]).check(&l(&["GPL"])), None);
        assert_eq!(spdx_alias("LGPLv2.1"), Some("LGPL-2.1-only"));
        // Deprecated SPDX ids match their current ones.
        for (old, id) in [
            ("GPL-1.0+", "GPL-1.0-or-later"),
            ("GPL-2.0", "GPL-2.0-only"),
            ("GPL-3.0+", "GPL-3.0-or-later"),
            ("LGPL-2.0", "LGPL-2.0-only"),
            ("LGPL-2.0+", "LGPL-2.0-or-later"),
            ("LGPL-2.1", "LGPL-2.1-only"),
            ("LGPL-3.0", "LGPL-3.0-only"),
            ("AGPL-3.0+", "AGPL-3.0-or-later"),
            ("GFDL-1.3", "GFDL-1.3-only"),
            (
                "GPL-2.0-with-classpath-exception",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            ("GPL-2.0-with-classpath-exception", "GPL-2.0-only"),
        ] {
            assert_eq!(
                policy(&[], &[id]).check(&l(&[old])),
                Some(LicenseReason::Denied),
                "{old} {id}"
            );
        }
        assert!(current_spdx("GPL-2").is_empty() && current_spdx("MIT").is_empty());
        // Free-form names with a dotted version.
        for (name, id) in [
            ("GPL 2.0", "GPL-2.0-only"),
            ("GPL2.0", "GPL-2.0-only"),
            ("GPL 3.0+", "GPL-3.0-or-later"),
            ("LGPL 3.0", "LGPL-3.0-only"),
            ("AGPL 3.0", "AGPL-3.0-only"),
            ("LGPL 2.1", "LGPL-2.1-only"),
        ] {
            assert_eq!(
                policy(&[], &[id]).check(&l(&[name])),
                Some(LicenseReason::Denied),
                "{name}"
            );
        }
        // Deprecated ids with an exception, and `-only+`.
        for (old, allowed) in [
            (
                "GPL-2.0 WITH Classpath-exception-2.0",
                "GPL-2.0-only WITH Classpath-exception-2.0",
            ),
            (
                "GPL-2.0+ WITH Classpath-exception-2.0",
                "GPL-2.0-or-later WITH Classpath-exception-2.0",
            ),
            ("eCos-2.0", "GPL-2.0-or-later WITH eCos-exception-2.0"),
            (
                "wxWindows",
                "LGPL-2.0-or-later WITH WxWindows-exception-3.1",
            ),
            ("GPL-2.0-only+", "GPL-2.0-or-later"),
        ] {
            assert_eq!(policy(&[allowed], &[]).check(&l(&[old])), None, "{old}");
        }
        assert_eq!(
            policy(&[], &["GPL-*"]).check(&l(&["eCos-2.0"])),
            Some(LicenseReason::Denied)
        );
        assert_eq!(
            policy(&[], &["LGPL-*"]).check(&l(&["wxWindows"])),
            Some(LicenseReason::Denied)
        );
        // Patterns are read the same way as licenses...
        assert_eq!(
            policy(&["LGPL-2.0+"], &[]).check(&l(&["LGPL-2.0-or-later"])),
            None
        );
        assert_eq!(
            policy(&["GPL-2.0+ WITH Classpath-exception-2.0"], &[])
                .check(&l(&["GPL-2.0-or-later WITH Classpath-exception-2.0"])),
            None
        );
        // ...except that a pattern naming an exception keeps it.
        for (p, plain) in [
            ("GPL-2.0-with-classpath-exception", "GPL-2.0-only"),
            ("eCos-2.0", "GPL-2.0-or-later"),
            ("wxWindows", "LGPL-2.0-or-later"),
        ] {
            assert_eq!(
                policy(&[p], &[]).check(&l(&[plain])),
                Some(LicenseReason::NotAllowed),
                "{p}"
            );
        }
        assert_eq!(
            policy(&["GPL-2.0-with-classpath-exception"], &[])
                .check(&l(&["GPL-2.0-only WITH Classpath-exception-2.0"])),
            None
        );
        assert_eq!(
            policy(&[], &["wxWindows"]).check(&l(&["LGPL-2.0-or-later"])),
            None
        );
        assert_eq!(policy(&["GPL-3.0"], &[]).check(&l(&["GPL-3.0-only"])), None);
        assert_eq!(
            policy(&["Apache 2.0"], &[]).check(&l(&["Apache-2.0"])),
            None
        );
        assert_eq!(
            policy(&[], &["GPLv3"]).check(&l(&["GPL-3.0-only"])),
            Some(LicenseReason::Denied)
        );
        // X11 is its own SPDX license, not MIT.
        assert_eq!(
            policy(&["MIT"], &[]).check(&l(&["X11"])),
            Some(LicenseReason::NotAllowed)
        );
    }

    #[test]
    fn stray_parenthesis_is_not_a_license_name() {
        for text in ["MIT OR )", "MIT WITH )", "MIT AND ("] {
            assert_eq!(
                parse(text),
                Expr::Leaf(Leaf {
                    full: text.into(),
                    base: text.into()
                }),
                "{text}"
            );
        }
    }

    #[test]
    fn denied_outranks_not_allowed_whatever_the_order() {
        let p = policy(&["MIT"], &["GPL-*"]);
        assert_eq!(
            p.check(&l(&["BSD-2-Clause", "GPL-3.0-only"])),
            Some(LicenseReason::Denied)
        );
        assert_eq!(
            p.check(&l(&["GPL-3.0-only", "BSD-2-Clause"])),
            Some(LicenseReason::Denied)
        );
    }

    #[test]
    fn violations_lists_failing_components() {
        let p = policy(&[], &["GPL-*"]);
        let c = |purl: &str, lic: &str| SbomComponent {
            purl: purl.into(),
            cpes: vec![],
            licenses: l(&[lic]),
            locations: l(&["/package-lock.json"]),
        };
        let v = p.violations(&[c("pkg:npm/a@1", "GPL-3.0-only"), c("pkg:npm/b@1", "MIT")]);
        assert_eq!(
            v,
            vec![LicenseViolation {
                purl: "pkg:npm/a@1".into(),
                licenses: l(&["GPL-3.0-only"]),
                reason: LicenseReason::Denied,
                locations: l(&["/package-lock.json"]),
            }]
        );
        assert!(LicensePolicy::default()
            .violations(&[c("pkg:npm/a@1", "GPL-3.0-only")])
            .is_empty());
    }

    #[test]
    fn malformed_expression_is_compared_whole() {
        assert_eq!(
            parse("MIT OR"),
            Expr::Leaf(Leaf {
                full: "MIT OR".into(),
                base: "MIT OR".into()
            })
        );
        assert_eq!(
            parse("(MIT"),
            Expr::Leaf(Leaf {
                full: "(MIT".into(),
                base: "(MIT".into()
            })
        );
    }

    #[test]
    fn split_patterns_trims_and_drops_empty() {
        assert_eq!(
            split_patterns(" MIT, Apache-2.0 WITH LLVM-exception ,,\nISC"),
            l(&["MIT", "Apache-2.0 WITH LLVM-exception", "ISC"])
        );
    }
}
