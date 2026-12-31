//! Synthetic report fixtures; no external directory or persisted credentials.
use dirlark::report::*;

fn csn(stamp: &str, sid: &str, sequence: &str) -> Csn {
    Csn::parse(&format!("{stamp}#{sequence}#{sid}#000000")).unwrap()
}
#[test]
fn csn_sid_fraction_calendar_and_sequence_are_validated() {
    let value = csn("20240229010203.123456Z", "aF1", "00000A");
    assert_eq!(value.sid, 0xaf1);
    assert_eq!(value.sequence, 10);
    assert_eq!(value.timestamp(), "2024-02-29 01:02:03.123456 UTC");
    for bad in [
        "20230229010203.123456Z#000000#001#000000",
        "20241301010203.123456Z#000000#001#000000",
        "20240101016003.123456Z#000000#001#000000",
        "20240101010203.123456Z#000000#xyz#000000",
        "20240101010203.123456Z#000000#0001#000000",
        "garbage",
        "éééééééééééééééééééé",
    ] {
        assert!(Csn::parse(bad).is_none(), "accepted {bad}");
    }
}
#[test]
fn lag_compares_matching_sid_and_preserves_subsecond_and_counter_drift() {
    let a = csn("20241231235959.500000Z", "001", "000000");
    let b = csn("20250101000000.750000Z", "001", "000000");
    assert!(replication_delta(&a, &b).contains("left behind; timestamp delta 1.250000 s"));
    assert!(replication_delta(&b, &a).contains("right behind"));
    assert_eq!(replication_delta(&a, &a), "In sync (0 s)");
    assert!(
        replication_delta(&a, &csn("20241231235959.500000Z", "001", "000001"))
            .contains("differ at the same timestamp")
    );
    assert_eq!(
        replication_delta(&a, &csn("20241231235959.500000Z", "002", "000000")),
        "Different SID"
    );
}
#[test]
fn lmdb_math_is_checked_and_zero_capacity_is_unknown() {
    let size = lmdb_size(75, 20, 100).unwrap();
    assert_eq!(
        (size.used_bytes, size.free_bytes, size.max_bytes),
        (307200, 81920, 409600)
    );
    assert_eq!(size.percent, Some(75.0));
    assert_eq!(lmdb_size(1, 1, 0).unwrap().percent, None);
    assert!(lmdb_size(u64::MAX, 1, 1).is_none());
    assert!(lmdb_size(1, u64::MAX, 1).is_none());
    assert!(lmdb_size(1, 1, u64::MAX).is_none());
}
#[test]
fn topology_only_emits_allowlisted_metadata_and_redacts_quoted_credentials() {
    let raw = r#"{0}rid=001 provider=ldaps://directory.example.org/dc=example??bindpw=sample-secret type=refreshAndPersist searchbase="dc=example,dc=org" credentials="sample-secret escaped\" phrase" binddn="cn=operator,dc=example" unknown=sample-secret"#;
    let safe = syncrepl_summary(raw);
    assert!(safe.contains("rid=1"));
    assert!(safe.contains("ldaps://directory.example.org"));
    assert!(safe.contains("credentials=<redacted>"));
    for hidden in ["sample-secret", "user:", "cn=operator", "bindpw="] {
        assert!(!safe.contains(hidden), "{safe}");
    }
    assert!(!syncrepl_summary("credentials='unterminated sample-secret").contains("sample-secret"));
    assert!(
        !syncrepl_summary("rid=1 searchbase=userPassword=sample-secret").contains("sample-secret")
    );
    assert!(
        !syncrepl_summary("rid=1 searchbase=pwdHistory=sample-secret").contains("sample-secret")
    );
    assert_eq!(
        server_id_summary("{2}7 ldaps://directory.example.org/?bindpw=sample-secret"),
        Some("7 ldaps://directory.example.org".into())
    );
    assert!(safe_url("https://example.org").is_none());
}
#[test]
fn indexes_are_grouped_and_normalized_independent_of_order() {
    let lines = vec![
        "{0}cn,uid eq,pres".into(),
        "uid sub,eq".into(),
        "userPassword eq".into(),
        "cn invalid".into(),
    ];
    let indexes = parse_indexes(&lines);
    assert_eq!(
        indexes["uid"].iter().cloned().collect::<Vec<_>>(),
        ["eq", "pres", "sub"]
    );
    assert_eq!(indexes["cn"].len(), 2);
    assert_eq!(
        indexes["userpassword"].iter().cloned().collect::<Vec<_>>(),
        ["eq"]
    );
}
fn sample(label: &str, state: State, value: &str) -> Report {
    let mut report = Report::new(label.into(), 0);
    let mut section = Section::new("indexes", "Configured indexes");
    section.state = state;
    section.push("cn", "cn", value);
    report.sections.push(section);
    report
}
#[test]
fn parity_reports_drift_and_incomplete_visibility_without_asserting_equality() {
    let left = sample("left.example.org", State::Available, "eq");
    let right = sample("right.example.org", State::Available, "eq,pres");
    assert!(
        parity(&left, &right)
            .iter()
            .any(|r| r.label == "cn" && r.changed)
    );
    let restricted = sample("right.example.org", State::Restricted(50), "eq");
    assert!(
        parity(&left, &restricted)
            .iter()
            .any(|r| r.detail.contains("Incomplete visibility"))
    );
    let mut missing = right.clone();
    missing.sections.clear();
    assert!(
        parity(&left, &missing)
            .iter()
            .any(|r| r.right.contains("Not collected"))
    );
}
#[test]
fn markdown_escapes_untrusted_directory_values_and_notes() {
    let report = sample(
        "<script>|example.org",
        State::Available,
        "<img src=x>|[link](https://example.org)\nnew",
    );
    let text = report.markdown();
    assert!(!text.contains("<script>"));
    assert!(!text.contains("<img"));
    assert!(text.contains("&lt;"));
    assert!(text.contains("\\|"));
    assert!(parity_markdown(&report, &report).contains("not atomic"));
}

#[test]
fn replication_parity_uses_matching_sids_and_reports_missing_sid() {
    let mut left = Report::new("left.example.org".into(), 0);
    let mut right = Report::new("right.example.org".into(), 0);
    let mut a = Section::new("replication", "Replication");
    let mut b = Section::new("replication", "Replication");
    for (sid, stamp) in [
        ("001", "20250101000000.000000Z"),
        ("002", "20250101000001.000000Z"),
    ] {
        let key = format!("dc=example|sid:{sid}");
        let value = csn(stamp, sid, "000000");
        a.push(&key, sid, &value.text);
        left.csns.insert(key, value);
    }
    let key = "dc=example|sid:001";
    let value = csn("20250101000005.000000Z", "001", "000000");
    b.push(key, "001", &value.text);
    right.csns.insert(key.into(), value);
    left.sections.push(a);
    right.sections.push(b);
    let rows = parity(&left, &right);
    assert!(
        rows.iter()
            .any(|r| r.detail.contains("timestamp delta 5.000000 s"))
    );
    assert!(rows.iter().any(|r| r.detail == "SID not observed on right"));
}
