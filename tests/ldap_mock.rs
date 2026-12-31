//! A minimal in-process LDAPS peer: generated test-only keys, no slapd or real credentials.
use dirlark::{
    directory::Directory,
    ldif::{AttributeChange, Change},
    model::Profile,
    paging::{self, Mode, Query},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::{
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

fn tlv(tag: u8, value: impl AsRef<[u8]>) -> Vec<u8> {
    let v = value.as_ref();
    let mut out = vec![tag];
    if v.len() < 128 {
        out.push(v.len() as u8);
    } else {
        let n = (v.len() as u32).to_be_bytes();
        let p = n.iter().position(|x| *x != 0).unwrap();
        out.push(0x80 | (4 - p) as u8);
        out.extend_from_slice(&n[p..]);
    }
    out.extend_from_slice(v);
    out
}
fn fields(mut input: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = vec![];
    while !input.is_empty() {
        let tag = input[0];
        let b = input[1];
        let (len, start) = if b < 128 {
            (b as usize, 2)
        } else {
            let n = (b & 127) as usize;
            let len = input[2..2 + n]
                .iter()
                .fold(0, |a, b| (a << 8) | *b as usize);
            (len, 2 + n)
        };
        out.push((tag, input[start..start + len].to_vec()));
        input = &input[start + len..];
    }
    out
}
fn message(id: &[u8], op: Vec<u8>) -> Vec<u8> {
    tlv(0x30, [tlv(2, id), op].concat())
}
fn result(id: &[u8], tag: u8, code: u8) -> Vec<u8> {
    message(
        id,
        tlv(tag, [tlv(10, [code]), tlv(4, []), tlv(4, [])].concat()),
    )
}
fn entry(id: &[u8], dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
    let attrs = attrs
        .iter()
        .flat_map(|(k, values)| {
            tlv(
                0x30,
                [
                    tlv(4, k),
                    tlv(
                        0x31,
                        values.iter().flat_map(|s| tlv(4, s)).collect::<Vec<_>>(),
                    ),
                ]
                .concat(),
            )
        })
        .collect::<Vec<_>>();
    message(id, tlv(0x64, [tlv(4, dn), tlv(0x30, attrs)].concat()))
}
fn raw_entry(id: &[u8], dn: &str, attrs: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
    let attributes = attrs
        .iter()
        .flat_map(|(name, values)| {
            tlv(
                0x30,
                [
                    tlv(4, name),
                    tlv(
                        0x31,
                        values.iter().flat_map(|v| tlv(4, v)).collect::<Vec<_>>(),
                    ),
                ]
                .concat(),
            )
        })
        .collect::<Vec<_>>();
    message(id, tlv(0x64, [tlv(4, dn), tlv(0x30, attributes)].concat()))
}

// Force a real TLS writer to retain its final record once. A socket may do
// exactly this under backpressure: write_all accepts plaintext, not delivery.
struct BackpressuredSocket {
    inner: TcpStream,
    pause_once: Arc<AtomicBool>,
}
impl AsyncRead for BackpressuredSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl AsyncWrite for BackpressuredSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.pause_once.swap(false, Ordering::AcqRel) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

type Bind = (Vec<u8>, Vec<u8>);
/// Request control OID and criticality as observed on the wire.
type RequestControlWire = (String, bool);
/// (protocolOp tag, op body, request controls).
type WriteOperation = (u8, Vec<u8>, Vec<RequestControlWire>);
type BindControlList = Vec<RequestControlWire>;
#[derive(Clone)]
struct SearchRequest {
    base: String,
    attrs: Vec<String>,
    controls: Vec<String>,
}
struct Mock {
    profile: Profile,
    _ca: tempfile::NamedTempFile,
    task: tokio::task::JoinHandle<()>,
    operations: Arc<Mutex<Vec<u8>>>,
    searches: Arc<Mutex<Vec<(String, u32)>>>,
    search_requests: Arc<Mutex<Vec<SearchRequest>>>,
    report_full: Arc<AtomicBool>,
    writes: Arc<Mutex<Vec<WriteOperation>>>,
    binds: Arc<Mutex<Vec<Bind>>>,
    bind_controls: Arc<Mutex<Vec<BindControlList>>>,
    generated: Arc<AtomicUsize>,
    buffered_tails: Arc<AtomicUsize>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Mock {
    async fn start(host: &str, expired: bool) -> Self {
        Self::start_with_validity(host, expired, false).await
    }
    async fn start_not_yet_valid(host: &str) -> Self {
        Self::start_with_validity(host, false, true).await
    }
    async fn start_with_validity(host: &str, expired: bool, not_yet_valid: bool) -> Self {
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let mut leaf = CertificateParams::new(vec![host.into()]).unwrap();
        if expired {
            leaf.not_before = rcgen::date_time_ymd(2000, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2001, 1, 1);
        } else if not_yet_valid {
            leaf.not_before = rcgen::date_time_ymd(2035, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2036, 1, 1);
        }
        let leaf_key = KeyPair::generate().unwrap();
        let issuer = Issuer::from_params(&ca, &ca_key);
        let cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let operations = Arc::new(Mutex::new(vec![]));
        let seen = operations.clone();
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen_writes = writes.clone();
        let binds = Arc::new(Mutex::new(vec![]));
        let seen_binds = binds.clone();
        let bind_controls = Arc::new(Mutex::new(Vec::new()));
        let seen_bind_controls = bind_controls.clone();
        let generated = Arc::new(AtomicUsize::new(0));
        let generated_task = generated.clone();
        let buffered_tails = Arc::new(AtomicUsize::new(0));
        let buffered_task = buffered_tails.clone();
        let report_full = Arc::new(AtomicBool::new(false));
        let report_full_peer = report_full.clone();
        let search_requests = Arc::new(Mutex::new(Vec::new()));
        let recorded_requests = search_requests.clone();
        let searches = Arc::new(Mutex::new(Vec::new()));
        let recorded_searches = searches.clone();
        let snapshot_reads = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                stream.set_nodelay(true).unwrap();
                let acceptor = acceptor.clone();
                let snapshot_reads = snapshot_reads.clone();
                let recorded_searches = recorded_searches.clone();
                let recorded_requests = recorded_requests.clone();
                let report_full = report_full_peer.clone();
                let seen = seen.clone();
                let seen_writes = seen_writes.clone();
                let seen_binds = seen_binds.clone();
                let seen_bind_controls = seen_bind_controls.clone();
                let generated = generated_task.clone();
                let buffered_tails = buffered_task.clone();
                tokio::spawn(async move {
                    let pause_once = Arc::new(AtomicBool::new(false));
                    let socket = BackpressuredSocket {
                        inner: stream,
                        pause_once: pause_once.clone(),
                    };
                    let Ok(mut stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    loop {
                        let Ok(tag) = stream.read_u8().await else {
                            return;
                        };
                        if tag != 0x30 {
                            return;
                        }
                        let Ok(b) = stream.read_u8().await else {
                            return;
                        };
                        let len = if b < 128 {
                            b as usize
                        } else {
                            let mut n = vec![0; (b & 127) as usize];
                            if stream.read_exact(&mut n).await.is_err() {
                                return;
                            }
                            n.iter().fold(0, |a, b| (a << 8) | *b as usize)
                        };
                        if len > 1024 * 1024 {
                            return;
                        }
                        let mut body = vec![0; len];
                        if stream.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let f = fields(&body);
                        let id = &f[0].1;
                        let (op, data) = &f[1];
                        seen.lock().unwrap().push(*op);
                        let request_controls = parse_request_controls(&f);
                        if matches!(*op, 0x66 | 0x68 | 0x6c | 0x4a) {
                            seen_writes.lock().unwrap().push((
                                *op,
                                data.clone(),
                                request_controls.clone(),
                            ));
                        }
                        if *op == 0x60 {
                            // Simple bind: version, name, [0] password.
                            let b = fields(data);
                            seen_binds
                                .lock()
                                .unwrap()
                                .push((b[1].1.clone(), b[2].1.clone()));
                            seen_bind_controls
                                .lock()
                                .unwrap()
                                .push(request_controls.clone());
                        }
                        let mut oversized = false;
                        let mut fragmented = false;
                        let mut truncated = false;
                        let reply = match op {
                            0x60 => result(id, 0x61, 0),
                            0x42 => return,
                            0x50 => continue,
                            0x63 => {
                                let parts = fields(data);
                                let base = String::from_utf8_lossy(&parts[0].1);
                                recorded_requests.lock().unwrap().push(SearchRequest {
                                    base: base.to_string(),
                                    attrs: fields(&parts[7].1)
                                        .into_iter()
                                        .map(|(_, value)| String::from_utf8(value).unwrap())
                                        .collect(),
                                    controls: request_controls
                                        .iter()
                                        .map(|(oid, _)| oid.clone())
                                        .collect(),
                                });
                                recorded_searches
                                    .lock()
                                    .unwrap()
                                    .push((base.to_string(), uint(&parts[2].1)));
                                if report_full.load(Ordering::Relaxed) && !base.is_empty() {
                                    assert_eq!(uint(&parts[2].1), 0);
                                    assert!(uint(&parts[3].1) <= 256);
                                    assert!(uint(&parts[4].1) <= 5);
                                    let entries = match base.as_ref() {
                                        "cn=Monitor" => entry(
                                            id,
                                            "cn=Database 1,cn=Monitor",
                                            &[
                                                ("namingContexts", &["dc=example"]),
                                                ("olmMDBPagesUsed", &["90"]),
                                                ("olmMDBPagesFree", &["5"]),
                                                ("olmMDBPagesMax", &["100"]),
                                                ("olmMDBEntries", &["25"]),
                                                ("monitorCounter", &["12"]),
                                                ("monitorOpInitiated", &["10"]),
                                                ("monitorOpCompleted", &["9"]),
                                                ("monitoredInfo", &["4"]),
                                                ("monitorTimestamp", &["20240101000000Z"]),
                                            ],
                                        ),
                                        "cn=config" => entry(
                                            id,
                                            "olcDatabase={1}mdb,cn=config",
                                            &[
                                                ("olcSuffix", &["dc=example"]),
                                                ("olcDbIndex", &["cn,uid eq,pres"]),
                                                (
                                                    "olcSyncRepl",
                                                    &[
                                                        "rid=001 provider=ldaps://directory.example.org credentials=synthetic-hidden-value type=refreshAndPersist",
                                                    ],
                                                ),
                                                (
                                                    "olcServerID",
                                                    &["{0}1 ldaps://directory.example.org"],
                                                ),
                                                ("olcMirrorMode", &["TRUE"]),
                                                ("olcSizeLimit", &["500"]),
                                                ("olcTimeLimit", &["10"]),
                                                ("olcPPolicyDefault", &["cn=default,dc=example"]),
                                            ],
                                        ),
                                        "cn=default,dc=example" => entry(
                                            id,
                                            &base,
                                            &[
                                                ("pwdMinLength", &["14"]),
                                                ("pwdLockout", &["TRUE"]),
                                                ("userPassword", &["synthetic-hidden-value"]),
                                                ("pwdHistory", &["synthetic-hidden-value"]),
                                            ],
                                        ),
                                        "dc=example" if uint(&parts[1].1) == 1 => {
                                            assert_eq!(uint(&parts[3].1), 100);
                                            entry(
                                                id,
                                                "ou=People,dc=example",
                                                &[("numSubordinates", &["42"])],
                                            )
                                        }
                                        "dc=example" => entry(
                                            id,
                                            &base,
                                            &[
                                                (
                                                    "contextCSN",
                                                    &[
                                                        "20240101000000.000000Z#000000#001#000000",
                                                        "20240101000001.500000Z#000000#002#000000",
                                                    ],
                                                ),
                                                ("numSubordinates", &["3"]),
                                            ],
                                        ),
                                        _ => Vec::new(),
                                    };
                                    stream
                                        .write_all(&[entries, result(id, 0x65, 0)].concat())
                                        .await
                                        .unwrap();
                                    stream.flush().await.unwrap();
                                    continue;
                                }
                                if base == "cn=Monitor" || base == "cn=config" {
                                    assert_eq!(
                                        uint(&parts[2].1),
                                        0,
                                        "Reports must not dereference aliases"
                                    );
                                    assert!(uint(&parts[3].1) <= 256);
                                    assert!(uint(&parts[4].1) <= 5);
                                    stream
                                        .write_all(&result(
                                            id,
                                            0x65,
                                            if base == "cn=Monitor" { 50 } else { 32 },
                                        ))
                                        .await
                                        .unwrap();
                                    stream.flush().await.unwrap();
                                    continue;
                                }
                                if base == "dc=slow" {
                                    continue;
                                }
                                if base.starts_with("dc=million") {
                                    if base == "dc=million-children" {
                                        assert_eq!(uint(&parts[1].1), 1);
                                    }
                                    let controls = f
                                        .get(2)
                                        .map(|(_, value)| fields(value))
                                        .unwrap_or_default();
                                    let find = |oid: &str| {
                                        controls.iter().find_map(|(_, raw)| {
                                            let c = fields(raw);
                                            (c[0].1 == oid.as_bytes())
                                                .then(|| c.last().unwrap().1.clone())
                                        })
                                    };
                                    let page = find(paging::PAGED);
                                    let vlv = find(paging::VLV);
                                    if base == "dc=million-forward-children" {
                                        assert_eq!(uint(&parts[1].1), 1);
                                        assert!(page.is_some());
                                        assert!(vlv.is_none());
                                        assert!(find(paging::SORT).is_none());
                                        let attrs: Vec<_> = fields(&parts[7].1)
                                            .into_iter()
                                            .map(|(_, raw)| String::from_utf8(raw).unwrap())
                                            .collect();
                                        assert_eq!(attrs, ["hasSubordinates", "objectClass"]);
                                    }
                                    let mut response_controls = vec![];
                                    let (offset, size) = if let Some(page) = page {
                                        let inner = fields(&page);
                                        let values = fields(&inner[0].1);
                                        let size = uint(&values[0].1);
                                        let offset = String::from_utf8(values[1].1.clone())
                                            .unwrap()
                                            .parse::<u32>()
                                            .unwrap_or(0);
                                        let next = (offset + size).min(1_000_000);
                                        let cookie = if size == 0 || next == 1_000_000 {
                                            String::new()
                                        } else {
                                            next.to_string()
                                        };
                                        response_controls.push(raw_control(
                                            paging::PAGED,
                                            tlv(0x30, [int(1_000_000), tlv(4, cookie)].concat()),
                                        ));
                                        (offset, size)
                                    } else if let Some(vlv) = vlv {
                                        assert!(find(paging::SORT).is_some());
                                        if base == "dc=million-fallback"
                                            || base.starts_with("dc=million-declined-")
                                        {
                                            let code = base
                                                .strip_prefix("dc=million-declined-")
                                                .and_then(|n| n.parse().ok())
                                                .unwrap_or(12);
                                            stream
                                                .write_all(&result(id, 0x65, code))
                                                .await
                                                .unwrap();
                                            stream.flush().await.unwrap();
                                            continue;
                                        }
                                        let inner = fields(&vlv);
                                        let values = fields(&inner[0].1);
                                        let target = fields(&values[2].1);
                                        let offset = uint(&target[0].1) - 1;
                                        let size = uint(&values[0].1) + uint(&values[1].1) + 1;
                                        response_controls.push(raw_control(
                                            paging::SORT_RESPONSE,
                                            tlv(0x30, tlv(10, [0])),
                                        ));
                                        response_controls.push(raw_control(
                                            paging::VLV_RESPONSE,
                                            tlv(
                                                0x30,
                                                [
                                                    int(offset + 1),
                                                    int(1_000_000),
                                                    tlv(10, [0]),
                                                    tlv(4, b"test-context"),
                                                ]
                                                .concat(),
                                            ),
                                        ));
                                        (offset, size)
                                    } else {
                                        (0, 25)
                                    };
                                    assert!(
                                        size <= 500,
                                        "client must never request an unbounded page"
                                    );
                                    let count = size.min(1_000_000 - offset);
                                    for n in offset..offset + count {
                                        let dn = format!("cn=Person{n:07},dc=example");
                                        stream
                                            .write_all(&entry(
                                                id,
                                                &dn,
                                                &[
                                                    ("cn", &["Scale fixture"]),
                                                    ("numSubordinates", &["0"]),
                                                ],
                                            ))
                                            .await
                                            .unwrap();
                                        generated.fetch_add(1, Ordering::Relaxed);
                                    }
                                    let mut done = fields(&result(id, 0x65, 0)).remove(0).1;
                                    done.extend(tlv(0xa0, response_controls.concat()));
                                    stream.write_all(&tlv(0x30, done)).await.unwrap();
                                    stream.flush().await.unwrap();
                                    continue;
                                }
                                let e = if base.is_empty() {
                                    entry(
                                        id,
                                        "",
                                        &[
                                            ("objectClass", &["top"]),
                                            (
                                                "supportedControl",
                                                &[paging::PAGED, paging::SORT, paging::VLV],
                                            ),
                                            ("namingContexts", &["dc=example"]),
                                            ("subschemaSubentry", &["cn=schema"]),
                                        ],
                                    )
                                } else if base == "dc=referral" {
                                    entry(id, &base, &[("cn", &["Referral fixture"])])
                                } else if base == "cn=schema" {
                                    entry(
                                        id,
                                        "cn=schema",
                                        &[("attributeTypes", &["( 2.5.4.3 NAME 'cn' )"])],
                                    )
                                } else if base == "cn=Snapshot,dc=example,dc=org" {
                                    let flipped =
                                        snapshot_reads.fetch_add(1, Ordering::AcqRel) % 2 == 1;
                                    raw_entry(
                                        id,
                                        &base,
                                        &[
                                            (
                                                if flipped {
                                                    "objectClass"
                                                } else {
                                                    "OBJECTCLASS"
                                                },
                                                vec![b"person".to_vec()],
                                            ),
                                            (
                                                if flipped { "cn" } else { "CN" },
                                                vec![b"Snapshot".to_vec()],
                                            ),
                                            (
                                                if flipped { "member" } else { "MEMBER" },
                                                if flipped {
                                                    vec![
                                                        b"two".to_vec(),
                                                        b"one".to_vec(),
                                                        b"one".to_vec(),
                                                    ]
                                                } else {
                                                    vec![
                                                        b"one".to_vec(),
                                                        b"one".to_vec(),
                                                        b"two".to_vec(),
                                                    ]
                                                },
                                            ),
                                            (
                                                if flipped {
                                                    "jpegphoto;binary"
                                                } else {
                                                    "JPEGPhoto;BINARY"
                                                },
                                                vec![vec![255, 0]],
                                            ),
                                            (
                                                if flipped {
                                                    "JPEGPhoto;BINARY"
                                                } else {
                                                    "jpegphoto;binary"
                                                },
                                                vec![b"ascii".to_vec()],
                                            ),
                                        ],
                                    )
                                } else if base == "cn=CredentialFixture,dc=example" {
                                    entry(
                                        id,
                                        "cn=CredentialFixture,dc=example",
                                        &[
                                            ("objectClass", &["person"]),
                                            ("cn", &["CredentialFixture"]),
                                            ("sn", &["Example"]),
                                            ("userPassword", &["{SSHA}synthetic-test-only-hash"]),
                                            ("unicodePwd;binary", &["synthetic-unicode-pwd"]),
                                        ],
                                    )
                                } else {
                                    entry(
                                        id,
                                        "cn=Pilot,dc=example",
                                        &[
                                            ("objectClass", &["person"]),
                                            ("cn", &["Pilot"]),
                                            ("sn", &["Example"]),
                                            ("subschemaSubentry", &["cn=schema"]),
                                        ],
                                    )
                                };
                                match base.as_ref() {
                                    "dc=overflow" => [e.repeat(501), result(id, 0x65, 0)].concat(),
                                    "dc=partial" => [e, result(id, 0x65, 4)].concat(),
                                    "dc=admin" => [e, result(id, 0x65, 11)].concat(),
                                    "dc=time" => [e, result(id, 0x65, 3)].concat(),
                                    "dc=byte-overflow" | "dc=byte-overflow-fragmented" => {
                                        oversized = true;
                                        fragmented = base.ends_with("-fragmented");
                                        [
                                            entry(
                                                id,
                                                "cn=Large,dc=example",
                                                &[(
                                                    "description",
                                                    &[&"x".repeat(paging::PAGE_BYTES)],
                                                )],
                                            ),
                                            result(id, 0x65, 0),
                                        ]
                                        .concat()
                                    }
                                    "dc=byte-truncated" => {
                                        truncated = true;
                                        let mut reply = entry(
                                            id,
                                            "cn=Large,dc=example",
                                            &[("description", &[&"x".repeat(paging::PAGE_BYTES)])],
                                        );
                                        reply.truncate(128);
                                        reply
                                    }
                                    "dc=referral" => [
                                        e,
                                        message(
                                            id,
                                            tlv(0x73, tlv(4, "ldaps://elsewhere.invalid:636")),
                                        ),
                                        result(id, 0x65, 0),
                                    ]
                                    .concat(),
                                    _ => [e, result(id, 0x65, 0)].concat(),
                                }
                            }
                            0x66 => result(id, 0x67, 0),
                            0x6c => result(id, 0x6d, 0),
                            0x68 => result(id, 0x69, 0),
                            0x4a => result(
                                id,
                                0x6b,
                                if data == b"cn=Denied,dc=example" {
                                    50
                                } else {
                                    0
                                },
                            ),
                            _ => return,
                        };
                        if oversized {
                            let (prefix, tail) = reply.split_at(reply.len() - 64);
                            for chunk in prefix.chunks(if fragmented { 4096 } else { prefix.len() })
                            {
                                if stream.write_all(chunk).await.is_err() {
                                    return;
                                }
                                if fragmented {
                                    tokio::task::yield_now().await;
                                }
                            }
                            if stream.flush().await.is_err() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            pause_once.store(true, Ordering::Release);
                            if stream.write_all(tail).await.is_err() {
                                return;
                            }
                            assert!(
                                stream.get_ref().1.wants_write(),
                                "fixture must retain the final TLS record"
                            );
                            buffered_tails.fetch_add(1, Ordering::Relaxed);
                        } else if stream.write_all(&reply).await.is_err() {
                            return;
                        }
                        // write_all accepts TLS plaintext; a final encrypted record can
                        // remain buffered after socket backpressure. Drain it before
                        // waiting for the next LDAP request, including on Windows.
                        if stream.flush().await.is_err() {
                            return;
                        }
                        if truncated {
                            return;
                        }
                    }
                });
            }
        });
        let mut ca_file = tempfile::NamedTempFile::new().unwrap();
        use std::io::Write;
        ca_file.write_all(ca_cert.pem().as_bytes()).unwrap();
        let profile = Profile {
            endpoint: format!("ldaps://localhost:{port}"),
            ca_bundle: ca_file.path().to_str().unwrap().into(),
            base_dn: "dc=example".into(),
            ..Default::default()
        };
        Self {
            profile,
            _ca: ca_file,
            task,
            operations,
            searches,
            search_requests,
            report_full,
            writes,
            binds,
            bind_controls,
            generated,
            buffered_tails,
        }
    }
}

fn parse_request_controls(message_fields: &[(u8, Vec<u8>)]) -> Vec<RequestControlWire> {
    let Some((_, raw)) = message_fields.iter().find(|(tag, _)| *tag == 0xa0) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_, control) in fields(raw) {
        let c = fields(&control);
        if c.is_empty() {
            continue;
        }
        let oid = String::from_utf8_lossy(&c[0].1).into_owned();
        let crit = c
            .iter()
            .find(|(tag, _)| *tag == 1)
            .map(|(_, v)| !v.is_empty() && v.iter().any(|b| *b != 0))
            .unwrap_or(false);
        out.push((oid, crit));
    }
    out
}
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
#[test]
fn ldaps_protocol_read_write_schema_and_unbind() {
    runtime().block_on(async {
        tokio::time::timeout(Duration::from_secs(10), async {
            let server = Mock::start("localhost", false).await;
            let (mut client, capture) = Directory::connect_observed(&server.profile, "")
                .await
                .unwrap();
            assert_eq!(capture.failure, None);
            assert_eq!(capture.endpoint_host, "localhost");
            assert!(
                capture
                    .trust_source
                    .starts_with("system trust store + CA bundle")
            );
            assert!(!capture.chain.is_empty());
            assert!(matches!(capture.protocol, Some("TLS 1.2" | "TLS 1.3")));
            let leaf = dirlark::certificates::inspect(
                &capture.chain[0],
                dirlark::certificates::Kind::Certificate,
                x509_parser::time::ASN1Time::now().timestamp(),
            )
            .unwrap();
            let fields = &leaf[0].certificate.as_ref().unwrap().fields;
            assert!(
                fields
                    .iter()
                    .any(|(name, value)| name.starts_with("SAN ") && value.contains("localhost"))
            );
            let root = client.read("").await.unwrap();
            assert_eq!(root.values("namingContexts"), vec!["dc=example"]);
            let found = client
                .search(
                    "dc=example",
                    ldap3::Scope::Subtree,
                    "(cn=Pilot)",
                    vec!["*".into()],
                )
                .await
                .unwrap();
            assert_eq!(found.len(), 1);
            assert!(
                !client.schema("dc=example").await.unwrap()[0]
                    .values("attributeTypes")
                    .is_empty()
            );
            client
                .apply(&Change::Modify {
                    dn: found[0].dn.clone(),
                    changes: vec![AttributeChange::Replace(
                        "description".into(),
                        vec![b"fixture".to_vec()],
                    )],
                })
                .await
                .unwrap();
            let mut new_entry = found[0].clone();
            new_entry
                .attrs
                .retain(|name, _| !dirlark::model::protected_attribute(name));
            client.apply(&Change::Add(new_entry)).await.unwrap();
            client
                .apply(&Change::Delete(found[0].dn.clone()))
                .await
                .unwrap();
            client.disconnect().await;
            let seen = server.operations.lock().unwrap();
            assert!(
                seen.contains(&0x60)
                    && seen.contains(&0x63)
                    && seen.contains(&0x66)
                    && seen.contains(&0x68)
                    && seen.contains(&0x4a)
            );
        })
        .await
        .unwrap();
    });
}
#[test]
fn simple_bind_requires_nonempty_secret_and_rejects_password_with_blank_bind_dn() {
    runtime().block_on(async {
        let mut server = Mock::start("localhost", false).await;
        // Blank Bind DN with a non-empty password must be rejected locally without sending an anonymous bind.
        for blank_dn in ["", "   "] {
            server.profile.bind_dn = blank_dn.into();
            let err = Directory::connect(&server.profile, "test-only-not-a-real-credential")
                .await
                .err()
                .unwrap();
            assert_eq!(err, dirlark::directory::BLANK_BIND_DN_WITH_PASSWORD);
            assert!(
                server.operations.lock().unwrap().is_empty(),
                "no LDAP operation may be sent when Bind DN is blank and password is non-empty"
            );
        }
        // Anonymous bind (blank Bind DN and blank password) remains unchanged and succeeds.
        server.profile.bind_dn.clear();
        let mut anon = Directory::connect(&server.profile, "").await.unwrap();
        anon.disconnect().await;
        // Exactly one bind, with an empty name and an empty password on the wire.
        assert_eq!(
            *server.binds.lock().unwrap(),
            vec![(Vec::<u8>::new(), Vec::<u8>::new())]
        );
        server.operations.lock().unwrap().clear();
        server.binds.lock().unwrap().clear();

        // Non-empty Bind DN with blank password is still rejected without network operations.
        server.profile.bind_dn = "cn=fixture,dc=example".into();
        assert!(Directory::connect(&server.profile, "").await.is_err());
        assert!(server.operations.lock().unwrap().is_empty());
        let mut c = Directory::connect(&server.profile, "test-only-not-a-real-credential")
            .await
            .unwrap();
        c.disconnect().await;
        // Positive control: an authenticated bind does carry the password, so the capture works.
        assert_eq!(
            *server.binds.lock().unwrap(),
            vec![(
                b"cn=fixture,dc=example".to_vec(),
                b"test-only-not-a-real-credential".to_vec()
            )]
        );
    });
}
#[test]
fn simple_bind_sends_the_exact_password_bytes_including_symbols() {
    // Symbols, quoting characters, LDAP/URL-special characters and non-ASCII text
    // must reach the server byte-for-byte, with no trimming or re-encoding.
    let secrets = [
        "p@ss\"w\\rd!#$%&'()*+,-./:;<=>?[]^_`{|}~",
        "caf\u{e9}-\u{a3}-\u{20ac}-\u{f8}-\u{1f511}",
        " leading and trailing space ",
        "tab\tinside",
    ];
    runtime().block_on(async {
        let mut server = Mock::start("localhost", false).await;
        server.profile.bind_dn = "uid=test.user,ou=People,dc=example".into();
        for secret in secrets {
            let mut c = Directory::connect(&server.profile, secret).await.unwrap();
            c.disconnect().await;
        }
        let seen = server.binds.lock().unwrap();
        assert_eq!(seen.len(), secrets.len());
        for ((dn, password), secret) in seen.iter().zip(secrets) {
            assert_eq!(dn, b"uid=test.user,ou=People,dc=example");
            assert_eq!(
                password,
                secret.as_bytes(),
                "bind password changed on the wire"
            );
        }
    });
}
#[test]
fn tls_rejects_unknown_ca_wrong_host_and_expired_certificate() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut unknown = server.profile.clone();
        unknown.ca_bundle.clear();
        let (unknown_err, unknown_capture) = Directory::connect_observed(&unknown, "")
            .await
            .err()
            .unwrap();
        assert!(
            unknown_err.contains("unknown CA") || unknown_err.contains("not trusted"),
            "unexpected unknown CA error: {unknown_err}"
        );
        assert_eq!(unknown_capture.failure, Some("Untrusted issuer"));
        assert_eq!(unknown_capture.endpoint_host, "localhost");
        assert_eq!(unknown_capture.trust_source, "system trust store");
        assert!(!unknown_capture.chain.is_empty());
        assert!(server.operations.lock().unwrap().is_empty());
        let untrusted_root = Mock::start("untrusted.example", false).await;
        unknown.tls_skip_hostname_verification = true;
        unknown.ca_bundle = untrusted_root._ca.path().to_string_lossy().into_owned();
        let (unknown_bypass_err, unknown_bypass_capture) =
            Directory::connect_observed(&unknown, "")
                .await
                .err()
                .unwrap();
        assert!(
            unknown_bypass_err
                .contains("hostname bypass does not bypass chain or signature checks")
                || unknown_bypass_err.contains("unknown CA")
                || unknown_bypass_err.contains("not trusted"),
            "hostname bypass must not accept an untrusted certificate: {unknown_bypass_err}"
        );
        assert_eq!(unknown_bypass_capture.failure, Some("Untrusted issuer"));
        let wrong = Mock::start("wrong.example", false).await;
        let (wrong_err, wrong_capture) = Directory::connect_observed(&wrong.profile, "")
            .await
            .err()
            .unwrap();
        assert!(
            wrong_err.contains("hostname mismatch") && wrong_err.contains("localhost"),
            "unexpected wrong host error: {wrong_err}"
        );
        assert_eq!(wrong_capture.failure, Some("Hostname mismatch"));
        assert!(!wrong_capture.chain.is_empty());
        assert!(wrong.operations.lock().unwrap().is_empty());
        let mut hostname_bypass = wrong.profile.clone();
        hostname_bypass.tls_skip_hostname_verification = true;
        let (mut connected, bypass_capture) = Directory::connect_observed(&hostname_bypass, "")
            .await
            .unwrap();
        assert!(bypass_capture.failure.is_none());
        assert!(!bypass_capture.chain.is_empty());
        connected.disconnect().await;
        let expired = Mock::start("localhost", true).await;
        let (expired_err, expired_capture) = Directory::connect_observed(&expired.profile, "")
            .await
            .err()
            .unwrap();
        assert!(
            expired_err.contains("expired"),
            "unexpected expired cert error: {expired_err}"
        );
        assert_eq!(expired_capture.failure, Some("Expired"));
        assert!(!expired_capture.chain.is_empty());
        assert!(expired.operations.lock().unwrap().is_empty());
        let mut expired_bypass = expired.profile.clone();
        expired_bypass.tls_skip_hostname_verification = true;
        let (expired_bypass_err, expired_bypass_capture) =
            Directory::connect_observed(&expired_bypass, "")
                .await
                .err()
                .unwrap();
        assert!(expired_bypass_err.contains("expired"));
        assert_eq!(expired_bypass_capture.failure, Some("Expired"));
        let future = Mock::start_not_yet_valid("localhost").await;
        let (future_err, future_capture) = Directory::connect_observed(&future.profile, "")
            .await
            .err()
            .unwrap();
        assert!(
            future_err.contains("not yet valid"),
            "unexpected future cert error: {future_err}"
        );
        assert_eq!(future_capture.failure, Some("Not yet valid"));
        assert!(!future_capture.chain.is_empty());
        assert!(future.operations.lock().unwrap().is_empty());
    });
}
#[test]
fn mock_server_credential_attributes_are_excluded_from_export_by_default_and_included_when_enabled()
{
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let entry = client
            .read("cn=CredentialFixture,dc=example")
            .await
            .unwrap();
        assert!(entry.attrs.contains_key("userpassword"));
        assert!(entry.attrs.contains_key("unicodepwd;binary"));
        let safe_export = dirlark::ldif::export(std::slice::from_ref(&entry));
        assert!(safe_export.contains("cn: CredentialFixture"));
        assert!(!safe_export.contains("userpassword"));
        assert!(!safe_export.contains("unicodepwd"));
        assert!(!safe_export.contains("synthetic-test-only-hash"));
        assert!(!safe_export.contains("synthetic-unicode-pwd"));
        let explicit_export =
            dirlark::ldif::export_with_credentials(std::slice::from_ref(&entry), true);
        assert!(explicit_export.contains("WARNING"));
        assert!(explicit_export.contains("userpassword: {SSHA}synthetic-test-only-hash"));
        assert!(explicit_export.contains("unicodepwd;binary: synthetic-unicode-pwd"));
        client.disconnect().await;
    });
}

#[test]
fn client_rejects_overflow_partial_results_and_referrals() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        for base in ["dc=overflow", "dc=partial", "dc=referral"] {
            let result = client
                .search(
                    base,
                    ldap3::Scope::Subtree,
                    "(objectClass=*)",
                    vec!["*".into()],
                )
                .await;
            assert!(
                result.is_err(),
                "{base} must not be presented as a complete search"
            );
        }
        assert_eq!(
            server
                .operations
                .lock()
                .unwrap()
                .iter()
                .filter(|op| **op == 0x60)
                .count(),
            1
        );
    });
}
#[test]
fn changed_entry_is_not_overwritten_and_import_reports_partial_progress() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let mut original = client.read("cn=Pilot,dc=example").await.unwrap();
        original
            .attrs
            .insert("description".into(), vec![b"older value".to_vec()]);
        let change = Change::Delete(original.dn.clone());
        assert!(
            client
                .apply_changes(&[change], Some(&original))
                .await
                .unwrap_err()
                .contains("changed on the server")
        );
        assert!(!server.operations.lock().unwrap().contains(&0x4a));
        let err = client
            .apply_changes(
                &[
                    Change::Delete("cn=First,dc=example".into()),
                    Change::Delete("cn=Denied,dc=example".into()),
                    Change::Delete("cn=NeverSent,dc=example".into()),
                ],
                None,
            )
            .await
            .unwrap_err();
        assert!(err.starts_with("1/3 records applied; stopped:"));
        assert_eq!(
            server
                .operations
                .lock()
                .unwrap()
                .iter()
                .filter(|op| **op == 0x4a)
                .count(),
            2
        );
    });
}

fn uint(value: &[u8]) -> u32 {
    value.iter().fold(0, |n, b| (n << 8) | u32::from(*b))
}
fn int(n: u32) -> Vec<u8> {
    let mut value = vec![0];
    value.extend(n.to_be_bytes());
    tlv(2, value)
}
fn raw_control(oid: &str, value: Vec<u8>) -> Vec<u8> {
    tlv(0x30, [tlv(4, oid), tlv(4, value)].concat())
}
fn scale_query(base: &str) -> Query {
    Query {
        base: base.into(),
        scope: 2,
        filter: "(objectClass=*)".into(),
        attrs: vec!["cn".into()],
        sort: "cn".into(),
        ordering_rule: String::new(),
        policy: Default::default(),
    }
}
#[test]
fn million_entry_peer_is_lazy_with_vlv_seek_and_forward_fallback() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let cancel = AtomicBool::new(false);
        let query = scale_query("dc=million");
        let first = client.page(&query, 25, None, None, &cancel).await.unwrap();
        assert_eq!(first.mode, Mode::Vlv);
        assert_eq!(first.total, Some(1_000_000));
        assert_eq!(first.entries.len(), 25);
        let last = client
            .page(&query, 25, first.next.as_ref(), Some(999_976), &cancel)
            .await
            .unwrap();
        assert_eq!(last.entries[0].dn, "cn=Person0999975,dc=example");
        assert!(last.next.is_none());
        assert_eq!(server.generated.load(Ordering::Relaxed), 50);
        let query = scale_query("dc=million-fallback");
        let mut page = client
            .page(&query, 500, None, None, &cancel)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "{e}; generated={}, ops={:?}",
                    server.generated.load(Ordering::Relaxed),
                    server.operations.lock().unwrap()
                )
            });
        assert_eq!(page.mode, Mode::Forward);
        assert!(page.warning.as_ref().unwrap().contains("forward-only"));
        assert_eq!(
            page.total, None,
            "RFC 2696 estimate must not be displayed as a total"
        );
        for n in 1..4 {
            page = client
                .page(&query, 500, page.next.as_ref(), None, &cancel)
                .await
                .unwrap();
            assert_eq!(
                page.entries[0].dn,
                format!("cn=Person{:07},dc=example", n * 500)
            );
        }
        assert_eq!(server.generated.load(Ordering::Relaxed), 2050);
        let cursor = page.next.take().unwrap();
        assert!(
            client
                .page(&scale_query("dc=another"), 25, Some(&cursor), None, &cancel)
                .await
                .is_err()
        );
        assert!(
            client
                .page(&query, 25, Some(&cursor), Some(100), &cancel)
                .await
                .is_err()
        );
        client.close_cursor(cursor).await;
        assert_eq!(
            server.generated.load(Ordering::Relaxed),
            2050,
            "closing the sequence must fetch no data"
        );
        for size in [0, 24, 501] {
            assert!(
                client
                    .page(&query, size, None, None, &cancel)
                    .await
                    .is_err()
            );
        }
    });
}
#[test]
fn in_flight_page_cancellation_abandons_without_breaking_connection() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        client.capabilities().await.unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            trigger.store(true, Ordering::Release);
        });
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            client.page(&scale_query("dc=slow"), 25, None, None, &cancel),
        )
        .await
        .unwrap()
        .err()
        .unwrap();
        assert!(error.contains("cancelled"));
        assert!(client.read("").await.is_ok());
        assert!(server.operations.lock().unwrap().contains(&0x50));
    });
}

#[test]
fn bounded_pages_report_server_limits_and_reject_oversized_responses() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let page = client
            .page(
                &scale_query("dc=partial"),
                25,
                None,
                None,
                &AtomicBool::new(false),
            )
            .await
            .unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(page.next.is_none());
        assert!(page.warning.unwrap().contains("size limit"));
        let error = client
            .page(
                &scale_query("dc=overflow"),
                25,
                None,
                None,
                &AtomicBool::new(false),
            )
            .await
            .err()
            .unwrap();
        assert!(error.contains("page size"));
    });
}

#[test]
fn paged_children_and_limit_byte_guards_remain_bounded() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let cancel = AtomicBool::new(false);
        let mut query = scale_query("dc=million-children");
        query.scope = 1;
        let first = client.page(&query, 500, None, None, &cancel).await.unwrap();
        let second = client
            .page(&query, 500, first.next.as_ref(), None, &cancel)
            .await
            .unwrap();
        assert_eq!(second.entries[0].dn, "cn=Person0000500,dc=example");
        assert_eq!(server.generated.load(Ordering::Relaxed), 1000);
        for (base, kind) in [("dc=admin", "administrative"), ("dc=time", "time")] {
            let page = client
                .page(&scale_query(base), 25, None, None, &cancel)
                .await
                .unwrap();
            assert_eq!(page.entries.len(), 1);
            assert!(page.next.is_none());
            assert!(page.warning.unwrap().contains(kind));
        }
        let error = client
            .page(&scale_query("dc=byte-overflow"), 25, None, None, &cancel)
            .await
            .err()
            .unwrap();
        assert!(
            error.contains("2 MiB"),
            "unexpected page error: {error}; buffered TLS tails: {}",
            server.buffered_tails.load(Ordering::Relaxed)
        );
        assert!(client.read("").await.is_ok());
    });
}

#[test]
fn oversized_pages_keep_byte_limit_under_concurrent_fragmented_tls_delivery() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut clients = tokio::task::JoinSet::new();
        // Eight prescribed, independent requests: coverage under load, not retries.
        for n in 0..8 {
            let profile = server.profile.clone();
            clients.spawn(async move {
                let mut client = Directory::connect(&profile, "").await.unwrap();
                let base = if n % 2 == 0 {
                    "dc=byte-overflow"
                } else {
                    "dc=byte-overflow-fragmented"
                };
                let error = client
                    .page(&scale_query(base), 25, None, None, &AtomicBool::new(false))
                    .await
                    .err()
                    .unwrap();
                assert!(
                    error.contains("2 MiB"),
                    "unexpected complete-page error: {error}"
                );
                assert!(
                    client.read("").await.is_ok(),
                    "connection must survive bounded page rejection"
                );
            });
        }
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
        assert_eq!(server.buffered_tails.load(Ordering::Relaxed), 8);
    });
}

#[test]
fn truncated_oversize_frame_is_transport_failure_not_a_fabricated_budget_error() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let error = client
            .page(
                &scale_query("dc=byte-truncated"),
                25,
                None,
                None,
                &AtomicBool::new(false),
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            error,
            "LDAP operation failed; verify TLS trust, hostname, connectivity and access rights"
        );
        assert_eq!(server.buffered_tails.load(Ordering::Relaxed), 0);
    });
}

#[test]
fn moddn_rename_move_encodes_flags_and_preserves_optimistic_checks() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let original = client.read("cn=Pilot,dc=example").await.unwrap();
        let rename = |expected| Change::ModDn {
            dn: original.dn.clone(),
            new_rdn: "cn=Renamed".into(),
            delete_old_rdn: false,
            new_superior: Some("ou=Other,dc=example".into()),
            expected,
        };
        client.apply(&rename(Some(original.clone()))).await.unwrap();
        let writes = server.writes.lock().unwrap().clone();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, 0x6c);
        let encoded = fields(&writes[0].1);
        assert_eq!(encoded[0], (4, original.dn.as_bytes().to_vec()));
        assert_eq!(encoded[1], (4, b"cn=Renamed".to_vec()));
        assert_eq!(encoded[2], (1, vec![0]));
        assert_eq!(encoded[3], (0x80, b"ou=Other,dc=example".to_vec()));
        assert!(
            client
                .apply(&rename(None))
                .await
                .unwrap_err()
                .contains("source snapshot")
        );
        let imported = client.prepare_changes(vec![rename(None)]).await.unwrap();
        assert!(matches!(
            &imported[0],
            Change::ModDn {
                expected: Some(_),
                ..
            }
        ));
        let same_parent = Change::ModDn {
            dn: original.dn.clone(),
            new_rdn: "cn=Another".into(),
            delete_old_rdn: true,
            new_superior: None,
            expected: Some(original.clone()),
        };
        client.apply(&same_parent).await.unwrap();
        let encoded = fields(&server.writes.lock().unwrap()[1].1);
        assert_eq!(encoded.len(), 3);
        assert_ne!(encoded[2].1, vec![0]);
        let mut stale = original.clone();
        stale
            .attrs
            .insert("description".into(), vec![b"stale".to_vec()]);
        assert!(
            client
                .apply(&rename(Some(stale)))
                .await
                .unwrap_err()
                .contains("changed on the server")
        );
        let root = Change::ModDn {
            dn: "".into(),
            new_rdn: "cn=x".into(),
            delete_old_rdn: true,
            new_superior: None,
            expected: None,
        };
        assert!(client.apply(&root).await.is_err());
        let protected = Change::ModDn {
            dn: original.dn.clone(),
            new_rdn: "userPassword=blocked".into(),
            delete_old_rdn: true,
            new_superior: None,
            expected: None,
        };
        assert!(client.apply(&protected).await.is_err());
        assert_eq!(server.writes.lock().unwrap().len(), 2);
    });
}

#[test]
fn individual_values_use_add_delete_operations_and_reject_credentials() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let original = client.read("cn=Pilot,dc=example").await.unwrap();
        let change = Change::Modify {
            dn: original.dn.clone(),
            changes: vec![
                AttributeChange::Add("member".into(), vec![b"cn=New,dc=example,dc=org".to_vec()]),
                AttributeChange::Delete(
                    "member".into(),
                    vec![b"cn=Old,dc=example,dc=org".to_vec()],
                ),
            ],
        };
        client
            .apply_changes(&[change], Some(&original))
            .await
            .unwrap();
        let writes = server.writes.lock().unwrap().clone();
        assert_eq!(writes.len(), 1);
        let request = fields(&writes[0].1);
        let changes = fields(&request[1].1);
        let add = fields(&changes[0].1);
        let delete = fields(&changes[1].1);
        assert_eq!(uint(&add[0].1), 0);
        assert_eq!(uint(&delete[0].1), 1);
        for (op, expected) in [
            (add, b"cn=New,dc=example,dc=org"),
            (delete, b"cn=Old,dc=example,dc=org"),
        ] {
            let attribute = fields(&op[1].1);
            assert_eq!(attribute[0].1, b"member");
            assert_eq!(fields(&attribute[1].1)[0].1, expected);
        }
        let blocked = Change::Modify {
            dn: original.dn.clone(),
            changes: vec![AttributeChange::Delete(
                "createTimestamp".into(),
                vec![b"20200101000000Z".to_vec()],
            )],
        };
        assert!(client.apply(&blocked).await.is_err());
        assert_eq!(server.writes.lock().unwrap().len(), 1);
        let password = Change::Modify {
            dn: original.dn.clone(),
            changes: vec![AttributeChange::Replace(
                "userPassword".into(),
                vec![b"{SSHA}synthetic-test-only-hash".to_vec()],
            )],
        };
        client.apply(&password).await.unwrap();
        assert_eq!(server.writes.lock().unwrap().len(), 2);
    });
}

#[test]
fn subtree_copy_is_bounded_read_only_and_credential_free() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let changes = client
            .copy_subtree(
                "cn=CredentialFixture,dc=example",
                "cn=Copy,dc=example",
                &AtomicBool::new(false),
            )
            .await
            .unwrap();
        assert_eq!(changes.len(), 1);
        let Change::Add(copy) = &changes[0] else {
            panic!()
        };
        assert_eq!(copy.values("cn"), ["Copy"]);
        assert!(
            !copy
                .attrs
                .keys()
                .any(|a| dirlark::model::protected_attribute(a))
        );
        assert!(!server.operations.lock().unwrap().contains(&0x68));
        let error = client
            .copy_subtree("dc=overflow", "ou=Copy,dc=example", &AtomicBool::new(false))
            .await
            .err()
            .unwrap();
        assert!(error.contains("250 entries"), "{error}");
        assert!(
            client
                .copy_subtree(
                    "cn=CredentialFixture,dc=example",
                    "cn=Copy,dc=example",
                    &AtomicBool::new(true)
                )
                .await
                .is_err()
        );
        assert!(!server.operations.lock().unwrap().contains(&0x68));
    });
}

#[test]
fn draft_reads_cancel_in_flight_without_breaking_the_connection() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        for rename in [false, true] {
            let cancelled = Arc::new(AtomicBool::new(false));
            let trigger = cancelled.clone();
            let stopper = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                trigger.store(true, Ordering::Release);
            });
            let error = tokio::time::timeout(Duration::from_secs(2), async {
                if rename {
                    client
                        .prepare_changes_with_cancel(
                            vec![Change::ModDn {
                                dn: "dc=slow".into(),
                                new_rdn: "dc=other".into(),
                                delete_old_rdn: true,
                                new_superior: None,
                                expected: None,
                            }],
                            &cancelled,
                        )
                        .await
                        .err()
                        .unwrap()
                } else {
                    client
                        .copy_subtree("dc=slow", "ou=Copy,dc=example", &cancelled)
                        .await
                        .err()
                        .unwrap()
                }
            })
            .await
            .expect("draft read should cancel promptly");
            assert!(error.contains("cancelled"));
            stopper.await.unwrap();
            assert!(client.read("cn=Pilot,dc=example").await.is_ok());
        }
        assert!(server.writes.lock().unwrap().is_empty());
    });
}

#[test]
fn optimistic_writes_allow_case_and_order_drift_but_reject_changed_multisets() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let original = client.read("cn=Snapshot,dc=example,dc=org").await.unwrap();
        assert!(
            original
                .attrs
                .keys()
                .all(|name| name == &name.to_ascii_lowercase())
        );
        assert_eq!(
            original.attrs["member"],
            vec![b"one".to_vec(), b"one".to_vec(), b"two".to_vec()]
        );
        assert_eq!(original.attrs["jpegphoto;binary"].len(), 2);
        assert!(original.attrs["jpegphoto;binary"].contains(&vec![255, 0]));
        assert!(original.attrs["jpegphoto;binary"].contains(&b"ascii".to_vec()));
        let modify = Change::Modify {
            dn: original.dn.clone(),
            changes: vec![AttributeChange::Add(
                "description".into(),
                vec![b"synthetic change".to_vec()],
            )],
        };
        client
            .apply_changes(std::slice::from_ref(&modify), Some(&original))
            .await
            .unwrap();
        let rename = |expected| Change::ModDn {
            dn: original.dn.clone(),
            new_rdn: "cn=Renamed".into(),
            delete_old_rdn: true,
            new_superior: None,
            expected: Some(expected),
        };
        client.apply(&rename(original.clone())).await.unwrap();
        assert_eq!(server.writes.lock().unwrap().len(), 2);
        let mut stale = original.clone();
        stale.attrs.get_mut("member").unwrap().pop();
        assert!(
            client
                .apply_changes(std::slice::from_ref(&modify), Some(&stale))
                .await
                .unwrap_err()
                .contains("changed on the server")
        );
        stale = original.clone();
        stale.attrs.get_mut("member").unwrap()[0] = b"changed".to_vec();
        assert!(
            client
                .apply(&rename(stale))
                .await
                .unwrap_err()
                .contains("changed on the server")
        );
        assert_eq!(server.writes.lock().unwrap().len(), 2);
    });
}

#[test]
fn search_policy_uses_wire_alias_deref_and_never_chases_referrals() {
    use dirlark::controls::{AliasDerefPolicy as Alias, ReferralPolicy};
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let cancel = AtomicBool::new(false);
        for (index, alias) in [
            Alias::Never,
            Alias::Searching,
            Alias::Finding,
            Alias::Always,
        ]
        .into_iter()
        .enumerate()
        {
            let mut query = scale_query("dc=million");
            query.policy.alias_deref = alias;
            let page = client.page(&query, 25, None, None, &cancel).await.unwrap();
            assert_eq!(
                server.searches.lock().unwrap().last().unwrap().1,
                index as u32
            );
            if let Some(cursor) = page.next {
                let mut changed = query.clone();
                changed.policy.referral = ReferralPolicy::Ignore;
                assert!(
                    client
                        .page(&changed, 25, Some(&cursor), None, &cancel)
                        .await
                        .err()
                        .unwrap()
                        .contains("another query")
                );
                client.close_cursor(cursor).await;
            }
        }
        let mut query = scale_query("dc=referral");
        assert!(client.page(&query, 25, None, None, &cancel).await.is_err());
        query.policy.referral = ReferralPolicy::Ignore;
        let page = client.page(&query, 25, None, None, &cancel).await.unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(page.next.is_none());
        assert!(page.warning.unwrap().contains("incomplete"));
        // Snapshot-based writes remain strict even on an Ignore search/profile.
        let mut profile = server.profile.clone();
        profile.request_policy.referral = ReferralPolicy::Ignore;
        profile.request_policy.alias_deref = Alias::Always;
        let mut ignore = Directory::connect(&profile, "").await.unwrap();
        assert_eq!(
            ignore
                .search(
                    "dc=referral",
                    ldap3::Scope::Subtree,
                    "(objectClass=*)",
                    vec!["cn".into()]
                )
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(server.searches.lock().unwrap().last().unwrap().1, 3);
        let expected = ignore.read("dc=referral").await.unwrap();
        assert!(
            ignore
                .apply_changes(&[Change::Delete(expected.dn.clone())], Some(&expected))
                .await
                .is_err()
        );
        assert_eq!(server.searches.lock().unwrap().last().unwrap().1, 0);
        assert!(server.writes.lock().unwrap().is_empty());
        query.policy.referral = ReferralPolicy::Follow;
        assert!(client.page(&query, 25, None, None, &cancel).await.is_err());
        assert_eq!(server.binds.lock().unwrap().len(), 2); // Only explicitly opened sessions.
    });
}

#[test]
fn loaded_result_columns_and_csv_keep_credentials_masked() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let entry = client
            .read("cn=CredentialFixture,dc=example")
            .await
            .unwrap();
        let requested = vec![
            "cn".into(),
            "USERPASSWORD".into(),
            "unicodePwd;binary".into(),
        ];
        let columns = dirlark::export::search_columns(&requested, std::slice::from_ref(&entry));
        assert_eq!(columns, ["dn", "cn", "USERPASSWORD", "unicodePwd;binary"]);
        let csv = dirlark::export::entries_to_csv(
            std::slice::from_ref(&entry),
            &dirlark::export::CsvOptions {
                columns,
                include_credentials: false,
            },
        )
        .unwrap();
        assert!(csv.contains("[credential hidden]"));
        assert!(!csv.contains("synthetic-test-only-hash"));
        assert!(!csv.contains("synthetic-unicode-pwd"));
        assert_eq!(
            dirlark::export::display_cell(&entry, "USERPASSWORD"),
            "[credential hidden]"
        );
    });
}

#[test]
fn worker_reports_successful_prefix_for_modification_audit() {
    use dirlark::directory::{Request, Response, Worker};
    async fn receive(worker: &Worker) -> Response {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok((_, response)) = worker.receiver.try_recv() {
                    return response;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("worker response")
    }
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let worker = Worker::start(eframe::egui::Context::default());
        worker
            .sender
            .send((
                0,
                Request::Connect(
                    server.profile.clone(),
                    zeroize::Zeroizing::new(String::new()),
                    false,
                ),
            ))
            .unwrap();
        assert!(matches!(receive(&worker).await, Response::Connected(..)));
        let changes = vec![
            Change::Add(dirlark::model::Entry {
                dn: "cn=New,dc=example".into(),
                attrs: [("cn".into(), vec![b"New".to_vec()])].into(),
            }),
            Change::Delete("cn=Denied,dc=example".into()),
            Change::Delete("cn=Unattempted,dc=example".into()),
        ];
        worker
            .sender
            .send((
                0,
                Request::Apply {
                    changes,
                    expected: None,
                    expected_entries: vec![],
                    policy: Default::default(),
                },
            ))
            .unwrap();
        match receive(&worker).await {
            Response::ApplyFailed { applied, error } => {
                assert_eq!(applied, 1);
                assert!(error.contains("1/3 records applied"));
            }
            _ => panic!("expected typed partial-write result"),
        }
        assert_eq!(
            server
                .operations
                .lock()
                .unwrap()
                .iter()
                .filter(|op| **op == 0x4a)
                .count(),
            1
        );
        worker.sender.send((0, Request::Disconnect)).unwrap();
        assert!(matches!(receive(&worker).await, Response::Disconnected));
    });
}

#[test]
fn review_batch_requires_a_snapshot_for_every_target() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let unrelated_snapshot = client
            .read("cn=CredentialFixture,dc=example")
            .await
            .unwrap();
        let result = client
            .apply_changes_with_expected_entries(
                &[Change::Delete("cn=Pilot,dc=example".into())],
                None,
                &[unrelated_snapshot],
            )
            .await;
        let writes = server
            .operations
            .lock()
            .unwrap()
            .iter()
            .filter(|op| **op == 0x4a)
            .count();
        assert!(
            result.is_err() && writes == 0,
            "missing per-DN snapshot silently bypassed preflight: result={result:?}, delete operations={writes}"
        );
    });
}

#[test]
fn review_batch_from_projected_search_handles_unchanged_entries() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let mut search_row = client.read("cn=Pilot,dc=example").await.unwrap();
        search_row.attrs.retain(|key, _| key == "cn"); // Exact projection requested by the default Search UI.
        let plan = dirlark::batch::plan_batch(
            &[search_row],
            &dirlark::batch::BatchOp::Modify(vec![AttributeChange::Replace(
                "description".into(),
                vec![b"new".to_vec()],
            )]),
        )
        .unwrap();
        let changes = plan
            .items
            .iter()
            .map(|item| item.change.clone())
            .collect::<Vec<_>>();
        let dns = changes
            .iter()
            .map(|c| c.dn().to_string())
            .collect::<Vec<_>>();
        // Staging path: refresh projected search rows to full * / + snapshots before apply.
        let expected = client
            .prepare_batch_expected(&dns, &std::sync::atomic::AtomicBool::new(false))
            .await
            .unwrap();
        let result = client
            .apply_changes_with_expected_entries(&changes, None, &expected)
            .await;
        assert!(
            result.is_ok(),
            "unchanged entry is rejected because cn-only search projection is compared with full * + snapshot: {result:?}"
        );
    });
}

#[test]
fn secops_operational_attrs_blocked_at_directory_boundary() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        for name in [
            "createTimestamp",
            "modifyTimestamp",
            "entryUUID",
            "entryCSN",
            "creatorsName",
            "modifiersName",
            "structuralObjectClass",
            "subschemaSubentry",
            "hasSubordinates",
            "ENTRYUUID;binary",
        ] {
            let mut entry = dirlark::model::Entry {
                dn: "cn=Probe,dc=example".into(),
                ..Default::default()
            };
            entry.attrs.insert(name.into(), vec![b"synthetic".to_vec()]);
            assert!(
                client.apply(&Change::Add(entry)).await.is_err(),
                "operational add accepted: {name}"
            );
            assert!(
                client
                    .apply(&Change::Modify {
                        dn: "cn=Pilot,dc=example".into(),
                        changes: vec![AttributeChange::Replace(
                            name.into(),
                            vec![b"synthetic".to_vec()]
                        )],
                    })
                    .await
                    .is_err(),
                "operational modify accepted: {name}"
            );
        }
        assert!(server.writes.lock().unwrap().is_empty());
    });
}

#[test]
fn secops_duplicate_batch_snapshots_fail_before_writes() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let snapshot = client.read("cn=Pilot,dc=example").await.unwrap();
        let result = client
            .apply_changes_with_expected_entries(
                &[Change::Delete(snapshot.dn.clone())],
                None,
                &[snapshot.clone(), snapshot],
            )
            .await;
        assert!(result.is_err());
        assert!(server.writes.lock().unwrap().is_empty());
    });
}

#[test]
fn secops_controls_dispatch_by_operation_on_the_wire() {
    runtime().block_on(async {
        use dirlark::controls::{
            OID_MANAGE_DSA_IT, OID_PASSWORD_POLICY, OID_PERMISSIVE_MODIFY, OID_TREE_DELETE,
            RequestPolicy,
        };
        let server = Mock::start("localhost", false).await;
        let mut profile = server.profile.clone();
        profile.request_policy = RequestPolicy {
            manage_dsa_it: true,
            password_policy: true,
            permissive_modify: true,
            tree_delete: true,
            ..Default::default()
        };
        let mut client = Directory::connect(&profile, "").await.unwrap();

        // Bind should carry PasswordPolicy only among the write-oriented set.
        let bind_ctrls = server.bind_controls.lock().unwrap().clone();
        assert!(
            bind_ctrls.last().is_some_and(|c| c
                .iter()
                .any(|(oid, crit)| { oid == OID_PASSWORD_POLICY && !*crit })),
            "bind missing PasswordPolicy control: {bind_ctrls:?}"
        );
        assert!(
            bind_ctrls.last().is_some_and(|c| {
                !c.iter().any(|(oid, _)| oid == OID_TREE_DELETE)
                    && !c.iter().any(|(oid, _)| oid == OID_PERMISSIVE_MODIFY)
            }),
            "bind must not carry TreeDelete/PermissiveModify: {bind_ctrls:?}"
        );

        // Delete: TreeDelete + ManageDsaIT; no PermissiveModify.
        client
            .apply(&Change::Delete("cn=Pilot,dc=example".into()))
            .await
            .unwrap();
        let writes = server.writes.lock().unwrap().clone();
        let delete = writes
            .iter()
            .find(|(op, _, _)| *op == 0x4a)
            .expect("delete write missing");
        assert!(
            delete.2.iter().any(|(oid, _)| oid == OID_TREE_DELETE),
            "delete missing TreeDelete: {:?}",
            delete.2
        );
        assert!(
            delete.2.iter().any(|(oid, _)| oid == OID_MANAGE_DSA_IT),
            "delete missing ManageDsaIT: {:?}",
            delete.2
        );
        assert!(
            !delete.2.iter().any(|(oid, _)| oid == OID_PERMISSIVE_MODIFY),
            "delete must not carry PermissiveModify: {:?}",
            delete.2
        );
        assert!(
            !delete.2.iter().any(|(oid, _)| oid == OID_PASSWORD_POLICY),
            "delete must not carry PasswordPolicy: {:?}",
            delete.2
        );

        // Modify: PermissiveModify + PasswordPolicy + ManageDsaIT; no TreeDelete.
        client
            .apply(&Change::Modify {
                dn: "cn=CredentialFixture,dc=example".into(),
                changes: vec![AttributeChange::Replace(
                    "description".into(),
                    vec![b"wire-check".to_vec()],
                )],
            })
            .await
            .unwrap();
        let writes = server.writes.lock().unwrap().clone();
        let modify = writes
            .iter()
            .rev()
            .find(|(op, _, _)| *op == 0x66)
            .expect("modify write missing");
        assert!(
            modify.2.iter().any(|(oid, _)| oid == OID_PERMISSIVE_MODIFY),
            "modify missing PermissiveModify: {:?}",
            modify.2
        );
        assert!(
            modify.2.iter().any(|(oid, _)| oid == OID_PASSWORD_POLICY),
            "modify missing PasswordPolicy: {:?}",
            modify.2
        );
        assert!(
            !modify.2.iter().any(|(oid, _)| oid == OID_TREE_DELETE),
            "modify must not carry TreeDelete: {:?}",
            modify.2
        );
    });
}

#[test]
fn directory_report_keeps_usable_sections_when_monitor_and_config_are_restricted() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let (mut client, capture) = Directory::connect_observed(&server.profile, "")
            .await
            .unwrap();
        let (sender, _) = std::sync::mpsc::channel();
        let request = dirlark::report::Request {
            request_id: uuid::Uuid::new_v4(),
            tab_id: uuid::Uuid::new_v4(),
            cancelled: Arc::new(AtomicBool::new(false)),
            reply: sender,
            label: "directory.example.org".into(),
            tls: Some(capture),
            contexts: vec!["dc=example".into()],
            schema_counts: Some((12, 24)),
        };
        let report = client.directory_report(&request).await;
        use dirlark::report::State;
        assert_eq!(report.section("identity").unwrap().state, State::Available);
        assert_eq!(report.section("tls").unwrap().state, State::Available);
        assert!(
            report
                .section("tls")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.key.ends_with(":expiry"))
        );
        assert_eq!(
            report.section("storage").unwrap().state,
            State::Restricted(50)
        );
        assert_eq!(report.section("indexes").unwrap().state, State::Unsupported);
        assert_eq!(report.section("policy").unwrap().state, State::Unsupported);
        assert!(
            report
                .section("schema")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value == "24")
        );
        assert!(report.markdown().contains("ACL rc=50"));
        let before = server.operations.lock().unwrap().len();
        request.cancelled.store(true, Ordering::Relaxed);
        let cancelled = client.directory_report(&request).await;
        assert_eq!(
            server.operations.lock().unwrap().len(),
            before,
            "Cancelled reports must issue no LDAP reads"
        );
        assert_eq!(cancelled.section("identity").unwrap().state, State::Error);

        assert!(
            server
                .operations
                .lock()
                .unwrap()
                .iter()
                .all(|op| matches!(op, 0x60 | 0x63))
        );
        client.disconnect().await;
    });
}

#[test]
fn directory_report_collects_operator_sections_without_exporting_passwords() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        server.report_full.store(true, Ordering::Relaxed);
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        let (sender, _) = std::sync::mpsc::channel();
        let request = dirlark::report::Request {
            request_id: uuid::Uuid::new_v4(),
            tab_id: uuid::Uuid::new_v4(),
            cancelled: Arc::new(AtomicBool::new(false)),
            reply: sender,
            label: "directory.example.org".into(),
            tls: None,
            contexts: vec![],
            schema_counts: None,
        };
        let report = client.directory_report(&request).await;
        assert_eq!(report.csns.len(), 2);
        let storage = report.section("storage").unwrap();
        assert!(storage.rows.iter().any(|r| r.value == "368640"));
        assert!(
            storage
                .rows
                .iter()
                .any(|r| r.value == "90.00%" && r.tone == dirlark::report::Tone::Critical)
        );
        assert_eq!(report.section("indexes").unwrap().rows.len(), 2);
        assert!(
            report
                .section("ous")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value == "42")
        );
        assert!(
            report
                .section("policy")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value == "14")
        );
        assert!(
            report
                .section("monitor")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value == "20240101000000Z")
        );
        assert!(
            report
                .section("limits")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value == "500")
        );
        assert!(
            report
                .section("topology")
                .unwrap()
                .rows
                .iter()
                .any(|r| r.value.contains("credentials=<redacted>"))
        );
        let markdown = report.markdown();
        assert!(!markdown.contains("synthetic-hidden-value"));
        assert!(!markdown.contains("pwdHistory"));
        assert!(
            server
                .operations
                .lock()
                .unwrap()
                .iter()
                .all(|op| matches!(op, 0x60 | 0x63))
        );
        client.disconnect().await;
    });
}

#[test]
fn explicitly_sorted_first_page_limits_fall_back_to_forward_paging() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        for code in [3, 4, 11, 51] {
            let query = scale_query(&format!("dc=million-declined-{code}"));
            let page = client
                .page(&query, 25, None, None, &AtomicBool::new(false))
                .await
                .unwrap();
            assert_eq!(page.mode, Mode::Forward);
            assert_eq!(page.entries.len(), 25);
            assert!(page.next.is_some());
            assert!(page.total.is_none());
            assert!(page.warning.as_deref().unwrap().contains("forward-only"));
            let requests: Vec<_> = server
                .search_requests
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.base == query.base)
                .cloned()
                .collect();
            assert_eq!(requests.len(), 2);
            assert!(requests[0].controls.contains(&paging::SORT.into()));
            assert!(requests[0].controls.contains(&paging::VLV.into()));
            assert!(requests[1].controls.contains(&paging::PAGED.into()));
            assert!(!requests[1].controls.contains(&paging::SORT.into()));
        }
    });
}
#[test]
fn default_search_and_child_projection_use_forward_paging_without_sort() {
    runtime().block_on(async {
        let server = Mock::start("localhost", false).await;
        let mut client = Directory::connect(&server.profile, "").await.unwrap();
        for children in [false, true] {
            let mut query = scale_query(if children {
                "dc=million-forward-children"
            } else {
                "dc=million-forward"
            });
            query.sort.clear();
            if children {
                query.scope = 1;
                query.attrs = vec!["hasSubordinates".into(), "objectClass".into()];
            }
            let page = client
                .page(&query, 25, None, None, &AtomicBool::new(false))
                .await
                .unwrap();
            assert_eq!(page.mode, Mode::Forward);
            assert!(page.total.is_none());
            assert_eq!(page.entries.len(), 25);
            let request = server
                .search_requests
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .clone();
            assert!(request.controls.contains(&paging::PAGED.into()));
            assert!(!request.controls.contains(&paging::VLV.into()));
            assert!(!request.controls.contains(&paging::SORT.into()));
            if children {
                assert_eq!(request.attrs, ["hasSubordinates", "objectClass"]);
            }
        }
    });
}
#[test]
fn quick_search_uses_exact_short_and_prefix_long_filters() {
    use dirlark::model::smart_filter;
    assert_eq!(smart_filter("ab").unwrap(), "(|(uid=ab)(cn=ab)(mail=ab))");
    assert_eq!(smart_filter("éé").unwrap(), "(|(uid=éé)(cn=éé)(mail=éé))");
    assert_eq!(
        smart_filter("abc").unwrap(),
        "(|(uid=abc*)(cn=abc*)(mail=abc*))"
    );
    assert_eq!(smart_filter("(cn=*abc*)").unwrap(), "(cn=*abc*)");
}
