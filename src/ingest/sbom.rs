//! CycloneDX JSON parsing. Only the few fields Heimdall needs are modelled.

use anyhow::{bail, Context};
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomComponent {
    pub purl: String,
    pub cpes: Vec<String>,
    pub licenses: Vec<String>,
    /// Files the component was found in (syft's `syft:location:*:path`).
    pub locations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSbom {
    pub components: Vec<SbomComponent>,
    pub skipped_without_purl: usize,
    pub image_digest: Option<String>,
}

#[derive(Deserialize)]
struct Bom {
    #[serde(rename = "bomFormat")]
    bom_format: Option<String>,
    metadata: Option<Metadata>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Metadata {
    component: Option<MetaComponent>,
}

#[derive(Deserialize)]
struct MetaComponent {
    #[serde(rename = "type")]
    kind: Option<String>,
    name: Option<String>,
    version: Option<String>,
    purl: Option<String>,
}

#[derive(Deserialize)]
struct Component {
    purl: Option<String>,
    cpe: Option<String>,
    #[serde(default)]
    properties: Vec<Property>,
    /// Display data only: entries that don't fit the CycloneDX shape are
    /// dropped instead of rejecting the SBOM, which would stop its inventory.
    #[serde(default, deserialize_with = "lenient_licenses")]
    licenses: Vec<LicenseChoice>,
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct LicenseChoice {
    license: Option<License>,
    expression: Option<String>,
}

#[derive(Deserialize)]
struct License {
    id: Option<String>,
    name: Option<String>,
}

fn lenient_licenses<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<LicenseChoice>, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Array(entries) => entries
            .into_iter()
            .filter_map(|e| serde_json::from_value(e).ok())
            .collect(),
        _ => Vec::new(),
    })
}

#[derive(Deserialize)]
struct Property {
    name: Option<String>,
    value: Option<String>,
}

pub fn parse(bytes: &[u8]) -> anyhow::Result<ParsedSbom> {
    let bom: Bom = serde_json::from_slice(bytes).context("not valid CycloneDX JSON")?;
    if bom.bom_format.as_deref() != Some("CycloneDX") {
        bail!("bomFormat is not CycloneDX");
    }

    let mut components: Vec<SbomComponent> = Vec::new();
    let mut skipped = 0;
    collect(&bom.components, &mut components, &mut skipped);

    let image_digest = bom
        .metadata
        .and_then(|m| m.component)
        .and_then(|c| container_digest(&c));

    Ok(ParsedSbom {
        components,
        skipped_without_purl: skipped,
        image_digest,
    })
}

/// Walk components depth-first. Components with the same purl are merged
/// (their cpes and licenses are combined, keeping first-seen order).
fn collect(list: &[Component], out: &mut Vec<SbomComponent>, skipped: &mut usize) {
    for c in list {
        match c.purl.as_deref().filter(|p| !p.is_empty()) {
            None => *skipped += 1,
            Some(purl) => {
                let cpes = component_cpes(c);
                let licenses = component_licenses(c);
                let locations = component_locations(c);
                match out.iter_mut().find(|e| e.purl == purl) {
                    Some(existing) => {
                        push_new(&mut existing.cpes, cpes);
                        push_new(&mut existing.licenses, licenses);
                        push_new(&mut existing.locations, locations);
                    }
                    None => out.push(SbomComponent {
                        purl: purl.to_string(),
                        cpes,
                        licenses,
                        locations,
                    }),
                }
            }
        }
        collect(&c.components, out, skipped);
    }
}

fn push_new(into: &mut Vec<String>, items: impl IntoIterator<Item = String>) {
    for item in items {
        if !into.contains(&item) {
            into.push(item);
        }
    }
}

fn component_licenses(c: &Component) -> Vec<String> {
    let found = c.licenses.iter().filter_map(|choice| {
        let license = choice.license.as_ref();
        let fields = [
            license.and_then(|l| l.id.as_deref()),
            license.and_then(|l| l.name.as_deref()),
            choice.expression.as_deref(),
        ];
        // Postgres text cannot hold NUL; such an entry is skipped whole, not
        // replaced by its next field.
        if fields.iter().flatten().any(|v| v.contains('\0')) {
            return None;
        }
        fields
            .into_iter()
            .flatten()
            .map(str::trim)
            .find(|v| !v.is_empty())
            .map(str::to_string)
    });
    let mut licenses = Vec::new();
    push_new(&mut licenses, found);
    licenses
}

/// Paths syft found the component in, from `syft:location:<n>:path`.
fn component_locations(c: &Component) -> Vec<String> {
    let mut out = Vec::new();
    push_new(
        &mut out,
        c.properties
            .iter()
            .filter(|p| {
                p.name.as_deref().is_some_and(|n| {
                    n.strip_prefix("syft:location:")
                        .is_some_and(|rest| rest.ends_with(":path"))
                })
            })
            .filter_map(|p| p.value.clone())
            .filter(|v| !v.is_empty()),
    );
    out
}

fn component_cpes(c: &Component) -> Vec<String> {
    let from_props = c
        .properties
        .iter()
        .filter(|p| {
            p.name
                .as_deref()
                .is_some_and(|n| n.starts_with("syft:cpe23"))
        })
        .filter_map(|p| p.value.clone());
    let mut cpes = Vec::new();
    push_new(
        &mut cpes,
        c.cpe
            .iter()
            .cloned()
            .chain(from_props)
            .filter(|cpe| !cpe.is_empty()),
    );
    cpes
}

/// A `sha256:...` digest from a container's version, or from an `@sha256:`
/// suffix in its name or purl.
fn container_digest(c: &MetaComponent) -> Option<String> {
    if c.kind.as_deref() != Some("container") {
        return None;
    }
    if let Some(v) = c.version.as_deref().filter(|v| v.starts_with("sha256:")) {
        return Some(v.to_string());
    }
    [c.name.as_deref(), c.purl.as_deref()]
        .into_iter()
        .flatten()
        .find_map(|s| {
            s.find("@sha256:").map(|i| {
                let digest = &s[i + 1..];
                // A purl may carry qualifiers after the digest.
                digest
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(digest)
                    .to_string()
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_components_flattened_and_purlless_counted() {
        let s = parse(include_bytes!("../../tests/fixtures/sbom/nested.cdx.json")).unwrap();
        assert_eq!(s.components.len(), 3);
        assert_eq!(s.skipped_without_purl, 1);
    }

    #[test]
    fn invalid_json_is_error_not_empty() {
        assert!(parse(b"{not json").is_err());
        assert!(parse(br#"{"bomFormat":"SPDX"}"#).is_err());
    }

    #[test]
    fn go_service_has_components_and_cpes() {
        let s = parse(include_bytes!(
            "../../tests/fixtures/sbom/go-service.cdx.json"
        ))
        .unwrap();
        assert_eq!(s.components.len(), 5);
        assert_eq!(s.image_digest, None);
        let gin = &s.components[0];
        assert_eq!(gin.purl, "pkg:golang/github.com/gin-gonic/gin@v1.9.0");
        // cpe field and first syft:cpe23 are identical: deduplicated.
        assert_eq!(gin.cpes.len(), 2);
    }

    #[test]
    fn duplicate_purls_merge_cpes() {
        let json = br#"{"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:npm/a@1","cpe":"cpe:x"},
            {"purl":"pkg:npm/a@1","properties":[{"name":"syft:cpe23","value":"cpe:y"},{"name":"syft:cpe23","value":"cpe:x"}]}
        ]}"#;
        let s = parse(json).unwrap();
        assert_eq!(s.components.len(), 1);
        assert_eq!(s.components[0].cpes, vec!["cpe:x", "cpe:y"]);
    }

    fn licenses_of(component: &str) -> Vec<String> {
        let json = format!(r#"{{"bomFormat":"CycloneDX","components":[{component}]}}"#);
        parse(json.as_bytes()).unwrap().components[0]
            .licenses
            .clone()
    }

    #[test]
    fn license_id_then_name_then_expression() {
        assert_eq!(
            licenses_of(
                r#"{"purl":"pkg:npm/a@1","licenses":[
                    {"license":{"id":"MIT","name":"MIT License"}},
                    {"license":{"name":" Custom EULA "}},
                    {"expression":"MIT OR Apache-2.0"}
                ]}"#
            ),
            vec!["MIT", "Custom EULA", "MIT OR Apache-2.0"]
        );
    }

    #[test]
    fn missing_or_blank_licenses_are_empty() {
        assert!(licenses_of(r#"{"purl":"pkg:npm/a@1"}"#).is_empty());
        assert!(licenses_of(
            r#"{"purl":"pkg:npm/a@1","licenses":[{"license":{"id":"  ","name":""}},{"expression":" "},{}]}"#
        )
        .is_empty());
    }

    #[test]
    fn malformed_licenses_are_dropped_not_fatal() {
        for licenses in [
            r#"null"#,
            r#""MIT""#,
            r#"["MIT"]"#,
            r#"[{"license":{"id":5}}]"#,
            r#"[{"license":{"id":"MI\u0000T"}}]"#,
            r#"[{"license":{"id":"MI\u0000T","name":"MIT"}}]"#,
        ] {
            let json = format!(
                r#"{{"bomFormat":"CycloneDX","components":[{{"purl":"pkg:npm/a@1","licenses":{licenses}}},{{"purl":"pkg:npm/b@1","licenses":[{{"license":{{"id":"MIT"}}}}]}}]}}"#
            );
            let s = parse(json.as_bytes()).unwrap_or_else(|e| panic!("{licenses}: {e:#}"));
            assert!(s.components[0].licenses.is_empty(), "{licenses}");
            assert_eq!(s.components[1].licenses, ["MIT"], "{licenses}");
        }
    }

    #[test]
    fn duplicate_purls_merge_licenses() {
        let json = br#"{"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:npm/a@1","licenses":[{"license":{"id":"MIT"}},{"license":{"id":"MIT"}}]},
            {"purl":"pkg:npm/a@1","licenses":[{"license":{"id":"GPL-3.0-only"}},{"license":{"id":"MIT"}}]}
        ]}"#;
        let s = parse(json).unwrap();
        assert_eq!(s.components.len(), 1);
        assert_eq!(s.components[0].licenses, vec!["MIT", "GPL-3.0-only"]);
    }

    #[test]
    fn syft_location_paths_are_kept_and_merged() {
        let json = br#"{"bomFormat":"CycloneDX","components":[
            {"purl":"pkg:npm/a@1","properties":[
                {"name":"syft:location:0:path","value":"/package-lock.json"},
                {"name":"syft:location:0:layerID","value":"sha256:abc"},
                {"name":"syft:package:foundBy","value":"javascript-lock-cataloger"}]},
            {"purl":"pkg:npm/a@1","properties":[
                {"name":"syft:location:1:path","value":"/app/package-lock.json"},
                {"name":"syft:location:0:path","value":"/package-lock.json"}]}
        ]}"#;
        let s = parse(json).unwrap();
        assert_eq!(
            s.components[0].locations,
            vec!["/package-lock.json", "/app/package-lock.json"]
        );
    }

    #[test]
    fn container_digest_from_version_name_or_purl() {
        let from = |meta: &str| {
            let json = format!(r#"{{"bomFormat":"CycloneDX","metadata":{{"component":{meta}}}}}"#);
            parse(json.as_bytes()).unwrap().image_digest
        };
        assert_eq!(
            from(r#"{"type":"container","name":"app","version":"sha256:abc"}"#).as_deref(),
            Some("sha256:abc")
        );
        assert_eq!(
            from(r#"{"type":"container","name":"reg/app@sha256:def"}"#).as_deref(),
            Some("sha256:def")
        );
        assert_eq!(
            from(r#"{"type":"container","name":"app","purl":"pkg:oci/app@sha256:fed?repository_url=r"}"#)
                .as_deref(),
            Some("sha256:fed")
        );
        assert_eq!(from(r#"{"type":"file","version":"sha256:abc"}"#), None);
    }
}
