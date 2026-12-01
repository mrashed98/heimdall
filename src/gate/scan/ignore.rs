//! The ignore file, in `.trivyignore` form, read the way Trivy reads it:
//! one advisory id per line, `#` starts a comment, `exp:YYYY-MM-DD` ends the
//! ignore on that date, and other words after the id are allowed. A line
//! whose `exp:` date cannot be read is skipped with a warning.

use chrono::NaiveDate;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IgnoreList {
    entries: Vec<(String, Option<NaiveDate>)>,
}

impl IgnoreList {
    /// The list, and a warning for each line it skipped.
    pub fn parse(text: &str) -> (IgnoreList, Vec<String>) {
        let mut entries = Vec::new();
        let mut warnings = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("");
            let mut words = line.split_whitespace();
            let Some(id) = words.next() else { continue };
            let date = words.find_map(|w| w.strip_prefix("exp:"));
            let expires = match date.map(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d")) {
                None => None,
                Some(Ok(d)) => Some(d),
                Some(Err(_)) => {
                    warnings.push(format!(
                        "line {}: exp:{} is not YYYY-MM-DD; {id} is not ignored",
                        n + 1,
                        date.unwrap_or_default()
                    ));
                    continue;
                }
            };
            entries.push((id.to_string(), expires));
        }
        (IgnoreList { entries }, warnings)
    }

    /// True when `id` is listed and its ignore has not expired by `today`.
    pub fn covers(&self, id: &str, today: NaiveDate) -> bool {
        self.entries
            .iter()
            .any(|(e, exp)| e.eq_ignore_ascii_case(id) && exp.is_none_or(|d| today < d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn comments_blank_lines_and_case() {
        let (l, w) = IgnoreList::parse("  \n# only a comment\nghsa-aaaa # trailing\n");
        assert!(w.is_empty());
        assert!(l.covers("GHSA-AAAA", day("2030-01-01")));
        assert!(!l.covers("only", day("2030-01-01")));
    }

    #[test]
    fn extra_words_after_the_id_are_allowed_as_trivy_allows_them() {
        let (l, w) = IgnoreList::parse("CVE-1 accepted by security exp:2027-01-01 see JIRA-1\n");
        assert!(w.is_empty());
        assert!(l.covers("CVE-1", day("2026-12-31")));
        assert!(!l.covers("CVE-1", day("2027-01-01")));
        assert!(!l.covers("accepted", day("2026-12-31")));
    }

    #[test]
    fn a_bad_date_skips_only_its_line_with_a_warning() {
        let (l, w) = IgnoreList::parse("CVE-1 exp:31-12-2026\nCVE-2\n");
        assert!(!l.covers("CVE-1", day("2026-01-01")));
        assert!(l.covers("CVE-2", day("2026-01-01")));
        assert_eq!(
            w,
            vec!["line 1: exp:31-12-2026 is not YYYY-MM-DD; CVE-1 is not ignored"]
        );
    }
}
