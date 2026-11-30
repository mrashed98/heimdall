//! License policy for CI: which licenses a build accepts.
//!
//! A pattern is an SPDX id or a license name, compared case-insensitively,
//! where `*` matches any run of characters (`GPL-*`, `AGPL-*`). Each license
//! an SBOM lists for a component is checked on its own; an SPDX expression
//! (`MIT OR Apache-2.0`, `(A AND B) OR C`) is acceptable when one choice it
//! offers is. An entry that is not a valid expression (`BSD License`, a
//! free-form name) is compared whole.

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseReason {
    /// A license matched a `deny` pattern.
    Denied,
    /// A license matched no `allow` pattern.
    NotAllowed,
    /// The SBOM lists no license (with `fail_unknown`).
    Unknown,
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

/// Values an SBOM uses to say it does not know.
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
        let mut worst = None;
        for entry in known {
            let expr = parse(entry);
            if expr.eval(&|leaf| self.leaf_ok(leaf)) {
                continue;
            }
            // Denied wins: it names the problem; "not allowed" only says the
            // allow list is missing something.
            if expr.any(&|leaf| self.denied(leaf)) {
                return Some(LicenseReason::Denied);
            }
            worst = Some(LicenseReason::NotAllowed);
        }
        worst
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
/// exception only grants more.
fn matches_any(patterns: &[String], leaf: &Leaf) -> bool {
    patterns
        .iter()
        .any(|p| glob(p, &leaf.full) || glob(p, &leaf.base))
}

/// Case-insensitive match where `*` stands for any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    // Classic two-pointer wildcard match with backtracking to the last `*`.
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

/// Comma-separated patterns, as CLI flags and action inputs give them.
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
        // Lower-case "or" and parentheses: not an SPDX expression.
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
        p.fail_unknown = true;
        assert_eq!(p.check(&[]), Some(LicenseReason::Unknown));
        assert_eq!(p.check(&l(&["unknown", " "])), Some(LicenseReason::Unknown));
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
