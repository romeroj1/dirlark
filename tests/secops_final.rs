//! Adversarial regressions from secops final audit (F1, F3, bounds).
use dirlark::{dsml, ldif, ldif_validate};

#[test]
fn secops_format_must_not_turn_credential_replace_into_delete() {
    let changes = ldif::parse(
        "dn: cn=user,dc=example\nchangetype: modify\nreplace: userPassword\nuserPassword: synthetic-marker\n-\n",
    )
    .unwrap();
    let formatted = ldif_validate::format_ldif(&changes, false);
    assert!(!formatted.contains("synthetic-marker"));
    let parsed = ldif::parse(&formatted);
    let destructive = parsed.as_ref().is_ok_and(|ops| {
        ops.iter().any(|op| {
            matches!(
                op,
                ldif::Change::Modify { changes, .. }
                    if changes.iter().any(|c| {
                        matches!(
                            c,
                            ldif::AttributeChange::Replace(n, v)
                                if n.eq_ignore_ascii_case("userPassword") && v.is_empty()
                        )
                    })
            )
        })
    });
    assert!(
        !destructive,
        "masked formatter produced an executable credential-clearing replace: {formatted}"
    );
}

#[test]
fn secops_dsml_must_reject_mismatched_xml_tags() {
    let xml = r#"<batchRequest><delRequest dn="cn=target,dc=example"/></notBatchRequest>"#;
    assert!(
        dsml::parse_batch_request(xml).is_err(),
        "malformed XML accepted as a delete request"
    );
}

#[test]
fn secops_dsml_must_reject_invalid_deleteoldrdn() {
    let xml = r#"<batchRequest><modDNRequest dn="cn=a,dc=example" newrdn="cn=b" deleteoldrdn="not-a-boolean"/></batchRequest>"#;
    assert!(
        dsml::parse_batch_request(xml).is_err(),
        "invalid boolean silently interpreted as false"
    );
}

#[test]
fn secops_dsml_operational_attribute_is_still_identified() {
    assert!(dirlark::model::operational_attribute("ENTRYuuid;binary"));
    assert!(dsml::parse_batch_request(r#"<!DOCTYPE x><batchRequest/>"#).is_err());
}

#[test]
fn secops_dsml_declared_resource_bounds_reject_oversize() {
    let records = format!(
        "<batchRequest>{}</batchRequest>",
        r#"<delRequest dn="cn=x,dc=example"/>"#.repeat(dsml::MAX_RECORDS + 1)
    );
    assert!(dsml::parse_batch_request(&records).is_err());
    let text = format!(
        r#"<batchRequest><addRequest dn="cn=x,dc=example"><attr name="cn"><value>{}</value></attr></addRequest></batchRequest>"#,
        "x".repeat(dsml::MAX_TEXT_NODE + 1)
    );
    assert!(dsml::parse_batch_request(&text).is_err());
    let attrs = (0..=dsml::MAX_ATTRIBUTES)
        .map(|i| format!(" a{i}=\"x\""))
        .collect::<String>();
    assert!(dsml::parse_batch_request(&format!("<batchRequest{attrs}/>")).is_err());
}
