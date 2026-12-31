mod report;
use crate::{
    ldif::{AttributeChange, Change},
    model::{Entry, Profile, operational_attribute},
    paging::{self, Capabilities, Cursor, Mode, Page, Query},
};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, Scope, SearchEntry, SearchOptions};
use std::{
    collections::HashSet,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;

pub const TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_TIMEOUT: Duration = Duration::from_millis(500);
pub const CONNECTION_RESET: &str =
    "LDAP connection closed after bounded cleanup; reconnect to continue";

/// Never let local stream cleanup hold the sequential worker indefinitely.
async fn abandon_search<'a, S, A>(
    stream: &mut ldap3::SearchStream<'a, S, A>,
    id: ldap3::RequestId,
) -> bool
where
    S: AsRef<str> + Send + Sync + 'a,
    A: AsRef<[S]> + Send + Sync + 'a,
{
    let abandoned = tokio::time::timeout(CLEANUP_TIMEOUT, stream.ldap_handle().abandon(id)).await;
    let finished = tokio::time::timeout(CLEANUP_TIMEOUT, stream.finish()).await;
    matches!(abandoned, Ok(Ok(()))) && finished.is_ok()
}
fn network_error(_: impl std::fmt::Display) -> String {
    "LDAP operation failed; verify TLS trust, hostname, connectivity and access rights".into()
}
fn endpoint_host(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_else(|| endpoint.into())
}
pub fn capture_host(endpoint: &str) -> String {
    url::Url::parse(endpoint)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_else(|| "server".into())
}
pub fn connect_error(err: &ldap3::LdapError, endpoint: &str) -> String {
    let host = endpoint_host(endpoint);
    let combined = format!("{err} {err:?}");
    let lower = combined.to_ascii_lowercase();
    if combined.contains("NotValidForName") || lower.contains("not valid for") {
        format!(
            "TLS certificate hostname mismatch for {host}: use a matching DNS name or explicitly enable the profile's hostname-mismatch option. Certificate-chain validation remains mandatory"
        )
    } else if combined.contains("UnknownIssuer") || lower.contains("unknown issuer") {
        "TLS certificate issuer is not trusted (unknown CA). Add the issuing CA PEM under TLS trust · extra CA bundle; hostname bypass does not bypass CA validation".into()
    } else if combined.contains("Expired")
        || lower.contains("certificate has expired")
        || combined.contains("NotValidYet")
        || lower.contains("not valid yet")
    {
        "TLS certificate has expired or is not yet valid; renew the server certificate. Hostname bypass does not bypass validity checks".into()
    } else if combined.contains("InvalidCertificate")
        || combined.contains("AlertReceived")
        || lower.contains("certificate")
        || lower.contains("handshake")
    {
        "TLS handshake failed: server certificate or TLS parameters were rejected; hostname bypass does not bypass chain or signature checks".into()
    } else if matches!(err, ldap3::LdapError::Timeout { .. }) || lower.contains("timed out") {
        format!("Connection to {host} timed out; verify the endpoint host, port and firewall rules")
    } else if lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("unreachable")
    {
        format!(
            "Connection to {host} was refused or unreachable; verify the LDAPS server is listening on the endpoint host and port"
        )
    } else if lower.contains("lookup address")
        || lower.contains("nodename nor servname")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
    {
        format!("DNS lookup failed for {host}; verify the endpoint hostname")
    } else {
        "LDAP connection failed; verify TLS trust, hostname, connectivity and access rights".into()
    }
}
pub fn ldap_code_description(rc: u32) -> &'static str {
    match rc {
        1 => "operationsError — server internal error",
        2 => "protocolError — request did not match server protocol rules",
        7 => "authMethodNotSupported — authentication method is not supported",
        8 => "strongerAuthRequired — server requires stronger authentication",
        10 => "referral — target entry resides on another server",
        12 => "unavailableCriticalExtension — required control is not supported",
        13 => "confidentialityRequired — TLS confidentiality is required",
        16 => "noSuchAttribute — requested attribute does not exist on the entry",
        17 => "undefinedAttributeType — attribute type is not defined in schema",
        18 => "inappropriateMatching — filter or sort rule does not match attribute syntax",
        19 => "constraintViolation — attribute value violates a directory constraint",
        20 => "attributeOrValueExists — attribute or value already exists on the entry",
        21 => "invalidAttributeSyntax — attribute value has invalid syntax",
        32 => "noSuchObject — base or target DN does not exist",
        33 => "aliasProblem — alias could not be dereferenced",
        34 => "invalidDNSyntax — distinguished name has invalid syntax",
        48 => "inappropriateAuthentication — bind credentials do not match authentication type",
        49 => "invalidCredentials — wrong bind DN or password",
        50 => "insufficientAccessRights — current identity does not have permission",
        51 => "busy — server is too busy to process the operation",
        52 => "unavailable — server is unavailable",
        53 => "unwillingToPerform — server refused to perform the operation",
        64 => "namingViolation — RDN violates naming rules",
        65 => "objectClassViolation — entry violates objectClass schema rules",
        66 => "notAllowedOnNonLeaf — operation is not allowed on an entry with children",
        67 => "notAllowedOnRDN — cannot remove or modify the RDN attribute directly",
        68 => "entryAlreadyExists — target entry already exists",
        _ => "operation was not successful",
    }
}
fn check(result: ldap3::LdapResult) -> Result<(), String> {
    if result.rc == 0 {
        Ok(())
    } else if matches!(result.rc, 3 | 4 | 11) {
        Err(limit_message(result.rc))
    } else {
        Err(format!(
            "LDAP result {} ({})",
            result.rc,
            ldap_code_description(result.rc)
        ))
    }
}
fn limit_message(code: u32) -> String {
    let kind = match code {
        3 => "time",
        4 => "size",
        _ => "administrative",
    };
    format!(
        "Server {kind} limit reached; results are incomplete. Refine your search (narrow the filter or base); if a page was refused, reduce the page size. No total is assumed"
    )
}
fn convert(raw: ldap3::ResultEntry) -> Entry {
    let found = SearchEntry::construct(raw);
    let mut attrs = std::collections::BTreeMap::<String, Vec<Vec<u8>>>::new();
    for (name, values) in found.attrs {
        attrs
            .entry(name.to_ascii_lowercase())
            .or_default()
            .extend(values.into_iter().map(String::into_bytes));
    }
    for (name, values) in found.bin_attrs {
        attrs
            .entry(name.to_ascii_lowercase())
            .or_default()
            .extend(values);
    }
    Entry {
        dn: found.dn,
        attrs,
    }
}

pub fn tls_config(
    ca_bundle: &str,
    skip_hostname: bool,
) -> Result<(Arc<rustls::ClientConfig>, crate::tls_observer::Slot), String> {
    if skip_hostname && ca_bundle.trim().is_empty() {
        return Err(
            "Hostname verification bypass requires an explicit CA bundle; system roots alone are not allowed".into(),
        );
    }
    let mut roots = rustls::RootCertStore::empty();
    if !skip_hostname {
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
    }
    if !ca_bundle.trim().is_empty() {
        let path = crate::model::expand_local_path(ca_bundle)
            .map_err(|_| "Cannot read selected CA bundle; check the PEM file path")?;
        let bytes = fs::read(path)
            .map_err(|_| "Cannot read selected CA bundle; check the PEM file path")?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("CA bundle exceeds 4 MiB".into());
        }
        use rustls::pki_types::pem::PemObject;
        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Invalid PEM CA bundle")?;
        if certs.is_empty() {
            return Err("CA bundle contains no certificates".into());
        }
        for cert in certs {
            roots.add(cert).map_err(|_| "Invalid CA certificate")?;
        }
    }
    if roots.is_empty() {
        return Err("No trusted root certificates available".into());
    }
    let slot = Arc::new(std::sync::Mutex::new(
        crate::tls_observer::Capture::default(),
    ));
    let verifier =
        crate::tls_observer::verifier(roots, slot.clone(), skip_hostname).map_err(str::to_owned)?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| "TLS configuration failed")?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();
    Ok((Arc::new(config), slot))
}
fn capture_for_profile(
    profile: &Profile,
    mut capture: crate::tls_observer::Capture,
) -> crate::tls_observer::Capture {
    capture.endpoint_host = capture_host(&profile.endpoint);
    capture.trust_source = if profile.tls_skip_hostname_verification {
        let name = std::path::Path::new(&profile.ca_bundle)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("CA bundle");
        format!("selected CA bundle · {name} (hostname check skipped)")
    } else if profile.ca_bundle.trim().is_empty() {
        "system trust store".into()
    } else {
        let name = std::path::Path::new(&profile.ca_bundle)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("CA bundle");
        format!("system trust store + CA bundle · {name}")
    };
    capture
}
struct ApplyFailure {
    applied: usize,
    error: String,
}

pub struct Directory {
    ldap: Ldap,
    driver: tokio::task::JoinHandle<()>,
    connection: uuid::Uuid,
    capabilities: Option<Capabilities>,
    policy: crate::controls::RequestPolicy,
    usable: bool,
}
impl Drop for Directory {
    fn drop(&mut self) {
        self.driver.abort();
    }
}
pub const BLANK_BIND_DN_WITH_PASSWORD: &str = "Bind DN is blank: this would connect anonymously and ignore the password. Enter a Bind DN or clear the password.";

impl Directory {
    pub async fn connect(profile: &Profile, password: &str) -> Result<Self, String> {
        Self::connect_observed(profile, password)
            .await
            .map(|(directory, _)| directory)
            .map_err(|(error, _)| error)
    }
    pub async fn connect_observed(
        profile: &Profile,
        password: &str,
    ) -> Result<(Self, crate::tls_observer::Capture), (String, crate::tls_observer::Capture)> {
        let (config, slot) = tls_config(&profile.ca_bundle, profile.tls_skip_hostname_verification)
            .map_err(|e| (e, capture_for_profile(profile, Default::default())))?;
        match Self::connect_with_config(profile, password, config).await {
            Ok(directory) => {
                let capture = slot.lock().map(|value| value.clone()).unwrap_or_default();
                Ok((directory, capture_for_profile(profile, capture)))
            }
            Err(error) => {
                let capture = slot.lock().map(|value| value.clone()).unwrap_or_default();
                Err((error, capture_for_profile(profile, capture)))
            }
        }
    }
    async fn connect_with_config(
        profile: &Profile,
        password: &str,
        config: Arc<rustls::ClientConfig>,
    ) -> Result<Self, String> {
        profile.validate()?;
        let bind_dn = profile.bind_dn.trim();
        if bind_dn.is_empty() && !password.is_empty() {
            return Err(BLANK_BIND_DN_WITH_PASSWORD.into());
        }
        if !bind_dn.is_empty() && password.is_empty() {
            return Err("Simple bind requires a nonempty password".into());
        }
        let settings = LdapConnSettings::new()
            .set_conn_timeout(TIMEOUT)
            .set_config(config);
        let (conn, ldap) = tokio::time::timeout(
            TIMEOUT,
            LdapConnAsync::with_settings(settings, &profile.endpoint),
        )
        .await
        .map_err(|_| {
            format!(
                "Connection to {} timed out; verify the endpoint host, port and firewall rules",
                endpoint_host(&profile.endpoint)
            )
        })?
        .map_err(|err| connect_error(&err, &profile.endpoint))?;
        let driver = tokio::spawn(async move {
            let _ = conn.drive().await;
        });
        let mut directory = Self {
            ldap,
            driver,
            connection: uuid::Uuid::new_v4(),
            capabilities: None,
            policy: profile.request_policy,
            usable: true,
        };
        let bind_controls = crate::controls::build_controls(&directory.policy.bind_kinds());
        let result = directory
            .ldap
            .with_timeout(TIMEOUT)
            .with_controls(bind_controls)
            .simple_bind(bind_dn, if bind_dn.is_empty() { "" } else { password })
            .await
            .map_err(network_error)?;
        check(result)?;
        Ok(directory)
    }
    pub async fn disconnect(&mut self) {
        let _ = self.ldap.with_timeout(TIMEOUT).unbind().await;
    }
    pub async fn search(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: Vec<String>,
    ) -> Result<Vec<Entry>, String> {
        if !self.usable {
            return Err(CONNECTION_RESET.into());
        }
        let mut stream = self
            .ldap
            .with_timeout(TIMEOUT)
            .with_search_options(
                SearchOptions::new()
                    .deref(self.policy.alias_deref.as_ldap())
                    .sizelimit(500)
                    .timelimit(10),
            )
            .streaming_search(base, scope, filter, attrs)
            .await
            .map_err(network_error)?;
        let id = stream.ldap_handle().last_id();
        let collected = tokio::time::timeout(TIMEOUT, async {
            let mut entries = Vec::new();
            let mut bytes = 0usize;
            while let Some(raw) = stream.next().await.map_err(network_error)? {
                if raw.is_ref() && self.policy.referral == crate::controls::ReferralPolicy::Ignore {
                    continue;
                }
                if raw.is_ref() || raw.is_intermediate() {
                    return Err(
                        "Referrals/intermediate results were not followed; results are incomplete"
                            .into(),
                    );
                }
                if entries.len() >= 500 {
                    return Err("Search exceeds the client limit of 500 entries".to_string());
                }
                let entry = convert(raw);
                bytes = bytes.saturating_add(paging::entry_bytes(&entry));
                if bytes > paging::PAGE_BYTES {
                    return Err("Search exceeds the 2 MiB client budget".into());
                }
                entries.push(entry);
            }
            Ok(entries)
        })
        .await
        .unwrap_or_else(|_| Err("Search deadline exceeded".into()));
        let entries = match collected {
            Ok(entries) => entries,
            Err(error) => {
                self.usable &= abandon_search(&mut stream, id).await;
                return Err(error);
            }
        };
        let result = stream.finish().await;
        if !(result.rc == 10 && self.policy.referral == crate::controls::ReferralPolicy::Ignore) {
            check(result.clone())?;
        }
        if !result.refs.is_empty()
            && self.policy.referral != crate::controls::ReferralPolicy::Ignore
        {
            return Err(
                "Search returned referrals; they were not followed and results are incomplete"
                    .into(),
            );
        }
        Ok(entries)
    }
    pub async fn capabilities(&mut self) -> Result<Capabilities, String> {
        if let Some(caps) = self.capabilities {
            return Ok(caps);
        }
        let root = self
            .search(
                "",
                Scope::Base,
                "(objectClass=*)",
                vec!["supportedControl".into()],
            )
            .await?;
        let caps = Capabilities::from_controls(
            &root
                .first()
                .map(|e| e.values("supportedControl"))
                .unwrap_or_default(),
        );
        self.capabilities = Some(caps);
        Ok(caps)
    }
    /// One bounded page, never an auto-paging adapter. Cookies stay on their original connection/query.
    pub async fn page(
        &mut self,
        query: &Query,
        size: u16,
        cursor: Option<&Cursor>,
        seek: Option<u32>,
        cancelled: &AtomicBool,
    ) -> Result<Page, String> {
        if !self.usable {
            return Err(CONNECTION_RESET.into());
        }
        query.validate(size)?;
        if cancelled.load(Ordering::Acquire) {
            return Err("Search cancelled; restart to continue".into());
        }
        if let Some(c) = cursor
            && (c.connection != self.connection || c.query != *query)
        {
            return Err(
                "Page cursor belongs to another query or connection; restart search".into(),
            );
        }
        let caps = self.capabilities().await?;
        let mut mode = cursor
            .map(|c| c.mode)
            .unwrap_or(if caps.vlv && !query.sort.is_empty() {
                Mode::Vlv
            } else if caps.paged {
                Mode::Forward
            } else {
                Mode::Limited
            });
        if seek.is_some() && mode != Mode::Vlv {
            return Err(
                "This server supports forward-only paging; restart to revisit evicted rows".into(),
            );
        }
        let mut cookie = cursor.map(|c| c.cookie.clone()).unwrap_or_default();
        let mut offset = seek.unwrap_or_else(|| cursor.map(|c| c.offset).unwrap_or(1));
        if offset == 0 || offset > i32::MAX as u32 {
            return Err("VLV position must be between 1 and 2147483647".into());
        }
        let mut total = cursor.and_then(|c| c.total);
        let mut warning = None;
        loop {
            let mut controls = match mode {
                Mode::Vlv => paging::vlv(
                    size,
                    offset,
                    total,
                    &cookie,
                    &query.sort,
                    &query.ordering_rule,
                ),
                Mode::Forward => vec![paging::paged(size, &cookie)],
                Mode::Limited => vec![],
            };
            controls.extend(crate::controls::build_controls(
                &query.policy.search_kinds(),
            ));
            self.policy = query.policy;
            let (entries, result) = self.fetch_page(query, size, controls, cancelled).await?;
            let value = |oid: &str| {
                result
                    .ctrls
                    .iter()
                    .find(|c| c.1.ctype == oid)
                    .and_then(|c| c.1.val.as_deref())
            };
            if !result.refs.is_empty()
                && query.policy.referral != crate::controls::ReferralPolicy::Ignore
            {
                return Err("Referrals were not followed; results are incomplete".into());
            }
            let ignored_referral = query.policy.referral == crate::controls::ReferralPolicy::Ignore
                && (!result.refs.is_empty() || result.rc == 10);
            if ignored_referral
                && matches!(result.rc, 0 | 10)
                && (result.rc == 10
                    || (value(paging::PAGED).is_none() && value(paging::VLV_RESPONSE).is_none()))
            {
                return Ok(Page {
                    entries,
                    next: None,
                    offset,
                    total: None,
                    mode: Mode::Limited,
                    warning: Some(
                        "Referrals ignored; results are incomplete and continuation is closed"
                            .into(),
                    ),
                });
            }
            let control_declined = value(paging::VLV_RESPONSE).is_some_and(|v| {
                paging::vlv_response(v).is_err_and(|e| e.starts_with("Server declined VLV"))
            });
            let declined_vlv = mode == Mode::Vlv
                && (control_declined
                    || matches!(result.rc, 12 | 18 | 53 | 60 | 76)
                    || (cursor.is_none() && matches!(result.rc, 3 | 4 | 11 | 51))
                    || (result.rc == 0
                        && (value(paging::VLV_RESPONSE).is_none()
                            || value(paging::SORT_RESPONSE).is_none()
                            || value(paging::SORT_RESPONSE)
                                .is_some_and(|v| paging::sort_response(v).is_err()))));
            if declined_vlv {
                mode = if caps.paged {
                    Mode::Forward
                } else {
                    Mode::Limited
                };
                cookie.clear();
                offset = 1;
                total = None;
                warning = Some(
                    "Server declined VLV/sort for this query; restarted with forward-only paging"
                        .into(),
                );
                continue;
            }
            if ignored_referral {
                warning = Some("Referrals ignored; results may be incomplete".into());
            }
            let limited = matches!(result.rc, 3 | 4 | 11);
            if result.rc != 0 && !limited && !(result.rc == 10 && ignored_referral) {
                check(result)?;
                unreachable!();
            }
            let mut next = None;
            if limited {
                warning = Some(limit_message(result.rc));
            } else if result.rc != 10 {
                match mode {
                    Mode::Forward => {
                        let missing_paging = if query.base.trim().is_empty() || query.scope == 0 {
                            "Server omitted the paging control (root DSE or base-scope entry does not paginate); choose a naming-context search base and Subtree scope"
                        } else {
                            "Server omitted the required paging response; choose a naming-context search base or narrow the query"
                        };
                        cookie =
                            paging::paged_response(value(paging::PAGED).ok_or(missing_paging)?)?;
                        if !cookie.is_empty() {
                            if entries.is_empty() {
                                return Err(
                                    "Server returned an empty continuing page; restart search"
                                        .into(),
                                );
                            }
                            next = Some(Cursor {
                                connection: self.connection,
                                query: query.clone(),
                                mode,
                                cookie,
                                offset: offset.saturating_add(entries.len() as u32),
                                total: None,
                            });
                        }
                    }
                    Mode::Vlv => {
                        paging::sort_response(
                            value(paging::SORT_RESPONSE).ok_or("Missing sort response")?,
                        )?;
                        let (position, count, context) = paging::vlv_response(
                            value(paging::VLV_RESPONSE).ok_or("Missing VLV response")?,
                        )?;
                        offset = position;
                        total = count;
                        let after = offset.saturating_add(entries.len() as u32);
                        if !entries.is_empty() && count.is_none_or(|n| after <= n) {
                            next = Some(Cursor {
                                connection: self.connection,
                                query: query.clone(),
                                mode,
                                cookie: context,
                                offset: after,
                                total,
                            });
                        }
                    }
                    Mode::Limited => {
                        warning = Some("Server does not advertise paging; showing one bounded window. Narrow the query to browse further".into());
                    }
                }
            }
            return Ok(Page {
                entries,
                next,
                offset,
                total,
                mode,
                warning,
            });
        }
    }
    async fn fetch_page(
        &mut self,
        query: &Query,
        size: u16,
        controls: Vec<ldap3::controls::RawControl>,
        cancelled: &AtomicBool,
    ) -> Result<(Vec<Entry>, ldap3::LdapResult), String> {
        let deadline = if size == 0 {
            Duration::from_secs(1)
        } else {
            TIMEOUT
        };
        let paginated = !controls.is_empty();
        let mut stream = self
            .ldap
            .with_timeout(deadline)
            .with_controls(controls)
            // RFC 2696 sizeLimit is for the entire sequence, not a page. The control,
            // streaming entry/byte guards and deadline enforce the client window.
            .with_search_options(
                SearchOptions::new()
                    .deref(query.policy.alias_deref.as_ldap())
                    .sizelimit(if paginated { 0 } else { i32::from(size) })
                    .timelimit(10),
            )
            .streaming_search(
                &query.base,
                [Scope::Base, Scope::OneLevel, Scope::Subtree][usize::from(query.scope)],
                &query.filter,
                query.attrs.clone(),
            )
            .await
            .map_err(network_error)?;
        let id = stream.ldap_handle().last_id();
        let mut ignored_referral = false;
        let collected = tokio::time::timeout(deadline, async {
            let cancellation = async { while !cancelled.load(Ordering::Acquire) { tokio::time::sleep(Duration::from_millis(20)).await; } };
            tokio::pin!(cancellation);
            let mut entries = Vec::new();
            let mut bytes = 0usize;
            loop {
                let raw = tokio::select! {
                    biased;
                    _ = &mut cancellation => return Err("Search cancelled; restart to continue".to_string()),
                    raw = stream.next() => raw.map_err(network_error)?,
                };
                let Some(raw) = raw else { break; };
                if raw.is_ref() && query.policy.referral == crate::controls::ReferralPolicy::Ignore { ignored_referral = true; continue; }
                if raw.is_ref() || raw.is_intermediate() { return Err("Referrals/intermediate results were not followed; results are incomplete".into()); }
                if entries.len() >= usize::from(size) { return Err("Server exceeded the requested page size; narrow the query".into()); }
                let entry = convert(raw);
                bytes = bytes.saturating_add(paging::entry_bytes(&entry));
                if bytes > paging::PAGE_BYTES { return Err("Page exceeds the 2 MiB client budget; request fewer attributes or a smaller page".into()); }
                entries.push(entry);
            }
            Ok(entries)
        }).await.unwrap_or_else(|_| Err("Search deadline exceeded; narrow the query or reduce page size".into()));
        match collected {
            Ok(entries) => {
                let mut result = stream.finish().await;
                // Record only presence; never accumulate peer referral URLs in memory.
                if ignored_referral {
                    result.refs.push("[ignored referral]".into());
                }
                Ok((entries, result))
            }
            Err(error) => {
                self.usable &= abandon_search(&mut stream, id).await;
                Err(error)
            }
        }
    }
    /// Release an idle RFC 2696 sequence. VLV contexts are server-managed.
    pub async fn close_cursor(&mut self, cursor: Cursor) {
        if self.usable
            && cursor.connection == self.connection
            && cursor.mode == Mode::Forward
            && !cursor.cookie.is_empty()
        {
            let _ = self
                .fetch_page(
                    &cursor.query,
                    0,
                    vec![paging::paged(0, &cursor.cookie)],
                    &AtomicBool::new(false),
                )
                .await;
        }
    }
    pub async fn read(&mut self, dn: &str) -> Result<Entry, String> {
        self.search(
            dn,
            Scope::Base,
            "(objectClass=*)",
            vec!["*".into(), "+".into()],
        )
        .await?
        .into_iter()
        .next()
        .ok_or("Entry was not returned".into())
    }
    async fn read_snapshot(&mut self, dn: &str, cancelled: &AtomicBool) -> Result<Entry, String> {
        let query = Query {
            base: dn.into(),
            scope: 0,
            filter: "(objectClass=*)".into(),
            attrs: vec!["*".into(), "+".into()],
            sort: "cn".into(),
            ordering_rule: String::new(),
            policy: Default::default(),
        };
        let (mut entries, result) = self.fetch_page(&query, 1, Vec::new(), cancelled).await?;
        check(result.clone())?;
        if !result.refs.is_empty() {
            return Err("Snapshot returned referrals; nothing was staged".into());
        }
        entries.pop().ok_or_else(|| "Entry was not returned".into())
    }

    pub async fn schema(&mut self, base: &str) -> Result<Vec<Entry>, String> {
        let root = self.read(base).await?;
        let schema = if let Some(dn) = root.values("subschemaSubentry").first() {
            dn.clone()
        } else {
            self.read("")
                .await?
                .values("subschemaSubentry")
                .first()
                .cloned()
                .ok_or("Server did not advertise a subschema entry")?
        };
        self.search(
            &schema,
            Scope::Base,
            "(objectClass=*)",
            vec![
                "attributeTypes".into(),
                "objectClasses".into(),
                "ldapSyntaxes".into(),
                "matchingRules".into(),
                "matchingRuleUse".into(),
            ],
        )
        .await
    }
    /// Read the complete bounded source before staging any copy; never copies a truncated result.
    pub async fn copy_subtree(
        &mut self,
        source: &str,
        target: &str,
        cancelled: &AtomicBool,
    ) -> Result<Vec<Change>, String> {
        if source.is_empty() || target.is_empty() || crate::dn::within(target, source)? {
            return Err("Copy target must be outside a non-root source subtree".into());
        }
        crate::dn::components(source)?;
        crate::dn::components(target)?;
        let mut stream = self
            .ldap
            .with_timeout(TIMEOUT)
            .with_search_options(
                SearchOptions::new()
                    .sizelimit((crate::ldif::MAX_RECORDS + 1) as i32)
                    .timelimit(10),
            )
            .streaming_search(source, Scope::Subtree, "(objectClass=*)", vec!["*"])
            .await
            .map_err(network_error)?;
        let id = stream.ldap_handle().last_id();
        let collected = tokio::time::timeout(TIMEOUT, async {
            let cancellation = async {
                while !cancelled.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::pin!(cancellation);
            let mut entries = Vec::new();
            let mut bytes = 0usize;
            loop {
                if cancelled.load(Ordering::Acquire) {
                    return Err("Subtree copy cancelled".to_string());
                }
                let raw = tokio::select! {
                    biased;
                    _ = &mut cancellation => return Err("Subtree copy cancelled".to_string()),
                    raw = stream.next() => raw.map_err(network_error)?,
                };
                let Some(raw) = raw else {
                    break;
                };
                if raw.is_ref() || raw.is_intermediate() {
                    return Err("Copy returned a referral; nothing was staged".into());
                }
                if entries.len() >= crate::ldif::MAX_RECORDS {
                    return Err("Subtree copy exceeds 250 entries; nothing was staged".into());
                }
                let entry = convert(raw);
                if crate::paging::entry_bytes(&entry) > crate::paging::PAGE_BYTES {
                    return Err(
                        "Subtree copy entry exceeds the 2 MiB page bound; nothing was staged"
                            .into(),
                    );
                }
                bytes = bytes.saturating_add(crate::entry_draft::entry_bytes(&entry));
                if bytes > crate::ldif::MAX_BYTES {
                    return Err("Subtree copy exceeds 16 MiB; nothing was staged".into());
                }
                entries.push(entry);
            }
            if cancelled.load(Ordering::Acquire) {
                return Err("Subtree copy cancelled".into());
            }
            Ok(entries)
        })
        .await
        .unwrap_or_else(|_| Err("Subtree copy deadline exceeded".into()));
        let entries = match collected {
            Ok(entries) => entries,
            Err(error) => {
                self.usable &= abandon_search(&mut stream, id).await;
                return Err(error);
            }
        };
        let result = stream.finish().await;
        check(result.clone())?;
        if !result.refs.is_empty() {
            return Err("Copy returned referrals; nothing was staged".into());
        }
        crate::entry_draft::copy_entries(&entries, source, target)
    }

    /// Imported renames need server snapshots before the user reviews them.
    pub async fn prepare_changes(&mut self, changes: Vec<Change>) -> Result<Vec<Change>, String> {
        self.prepare_changes_with_cancel(changes, &AtomicBool::new(false))
            .await
    }
    pub async fn prepare_changes_with_cancel(
        &mut self,
        mut changes: Vec<Change>,
        cancelled: &AtomicBool,
    ) -> Result<Vec<Change>, String> {
        if changes.len() > crate::ldif::MAX_RECORDS {
            return Err("Preview exceeds 250 records".into());
        }
        let mut bytes = 0usize;
        for change in &mut changes {
            if let Change::ModDn {
                dn,
                new_rdn,
                new_superior,
                expected,
                ..
            } = change
            {
                crate::dn::renamed(dn, new_rdn, new_superior.as_deref())?;
                let source = self.read_snapshot(dn, cancelled).await?;
                let size = crate::paging::entry_bytes(&source);
                bytes = bytes.saturating_add(size);
                if size > crate::paging::PAGE_BYTES || bytes > crate::ldif::MAX_BYTES {
                    return Err("Rename snapshots exceed preview memory bounds".into());
                }
                *expected = Some(source);
            }
        }
        Ok(changes)
    }

    pub async fn apply_changes(
        &mut self,
        changes: &[Change],
        expected: Option<&Entry>,
    ) -> Result<usize, String> {
        self.apply_changes_detailed(changes, expected, &[], self.policy)
            .await
            .map_err(|failure| failure.error)
    }

    pub async fn apply_changes_with_expected_entries(
        &mut self,
        changes: &[Change],
        expected: Option<&Entry>,
        expected_entries: &[Entry],
    ) -> Result<usize, String> {
        self.apply_changes_detailed(changes, expected, expected_entries, self.policy)
            .await
            .map_err(|failure| failure.error)
    }

    /// Read full `*`/`+` snapshots for each DN (batch staging / optimistic baselines).
    pub async fn prepare_batch_expected(
        &mut self,
        dns: &[String],
        cancelled: &AtomicBool,
    ) -> Result<Vec<Entry>, String> {
        if dns.len() > crate::batch::MAX_BATCH_RECORDS {
            return Err(format!(
                "Too many batch snapshots; maximum {}",
                crate::batch::MAX_BATCH_RECORDS
            ));
        }
        let mut out = Vec::with_capacity(dns.len());
        let mut seen = std::collections::BTreeSet::new();
        for dn in dns {
            let key = dn.to_ascii_lowercase();
            if !seen.insert(key) {
                return Err(format!("Duplicate batch snapshot DN: {dn}"));
            }
            if cancelled.load(Ordering::Acquire) {
                return Err("Batch snapshot prepare cancelled".into());
            }
            out.push(self.read_snapshot(dn, cancelled).await?);
        }
        Ok(out)
    }

    async fn apply_changes_detailed(
        &mut self,
        changes: &[Change],
        expected: Option<&Entry>,
        expected_entries: &[Entry],
        policy: crate::controls::RequestPolicy,
    ) -> Result<usize, ApplyFailure> {
        self.policy = policy;
        let batch_mode = !expected_entries.is_empty();
        let max_records = if batch_mode {
            crate::batch::MAX_BATCH_RECORDS
        } else {
            crate::ldif::MAX_RECORDS
        };
        if changes.len() > max_records {
            return Err(ApplyFailure {
                applied: 0,
                error: format!("Too many write records; maximum {max_records}"),
            });
        }
        // Index batch snapshots by lowercase DN; reject duplicates and incomplete coverage.
        let mut expected_by_dn: std::collections::BTreeMap<String, &Entry> =
            std::collections::BTreeMap::new();
        if batch_mode {
            for entry in expected_entries {
                let key = entry.dn.to_ascii_lowercase();
                if expected_by_dn.insert(key.clone(), entry).is_some() {
                    return Err(ApplyFailure {
                        applied: 0,
                        error: format!(
                            "Duplicate batch snapshot for {}; each target DN needs one snapshot",
                            entry.dn
                        ),
                    });
                }
            }
            for change in changes {
                let key = change.dn().to_ascii_lowercase();
                if !expected_by_dn.contains_key(&key) {
                    return Err(ApplyFailure {
                        applied: 0,
                        error: format!(
                            "Missing batch snapshot for {}; every target DN requires a full-entry expected snapshot",
                            change.dn()
                        ),
                    });
                }
            }
        } else if let Some(original) = expected {
            expected_by_dn.insert(original.dn.to_ascii_lowercase(), original);
        }
        // Legacy single-expected draft path: verify once up front.
        if !batch_mode && let Some(original) = expected {
            let current = self
                .read_snapshot(&original.dn, &AtomicBool::new(false))
                .await
                .map_err(|error| ApplyFailure { applied: 0, error })?;
            if current.dn != original.dn || !current.has_same_attributes(original) {
                return Err(ApplyFailure {
                    applied: 0,
                    error: "Entry changed on the server; reload and review the draft again".into(),
                });
            }
        }
        for (applied, change) in changes.iter().enumerate() {
            if batch_mode {
                let original = expected_by_dn
                    .get(&change.dn().to_ascii_lowercase())
                    .expect("coverage validated");
                let current = self
                    .read_snapshot(&original.dn, &AtomicBool::new(false))
                    .await
                    .map_err(|error| ApplyFailure { applied, error })?;
                if current.dn != original.dn || !current.has_same_attributes(original) {
                    return Err(ApplyFailure {
                        applied,
                        error: format!(
                            "{applied}/{} records applied; stopped: entry {} changed on the server; reload and review the batch again",
                            changes.len(),
                            original.dn
                        ),
                    });
                }
            }
            if let Err(error) = self.apply(change).await {
                return Err(ApplyFailure {
                    applied,
                    error: format!(
                        "{applied}/{} records applied; stopped: {error}",
                        changes.len()
                    ),
                });
            }
        }
        Ok(changes.len())
    }
    fn write_controls_for(&self, change: &Change) -> Vec<ldap3::controls::RawControl> {
        let op = match change {
            Change::Add(_) => crate::controls::WriteOpKind::Add,
            Change::Delete(_) => crate::controls::WriteOpKind::Delete,
            Change::Modify { .. } => crate::controls::WriteOpKind::Modify,
            Change::ModDn { .. } => crate::controls::WriteOpKind::ModDn,
        };
        crate::controls::build_controls(&self.policy.write_kinds_for(op))
    }

    pub async fn apply(&mut self, change: &Change) -> Result<(), String> {
        if change.dn().trim().is_empty() {
            return Err("Root DSE writes are forbidden".into());
        }
        let controls = self.write_controls_for(change);
        let result = match change {
            Change::Add(e) => {
                if e.attrs.keys().any(|a| operational_attribute(a)) {
                    return Err("Operational attributes cannot be imported".into());
                }
                let attrs = e
                    .attrs
                    .iter()
                    .map(|(k, v)| {
                        (
                            k.as_bytes().to_vec(),
                            v.iter().cloned().collect::<HashSet<_>>(),
                        )
                    })
                    .collect();
                self.ldap
                    .with_timeout(TIMEOUT)
                    .with_controls(controls)
                    .add(&e.dn, attrs)
                    .await
            }
            Change::Delete(dn) => {
                self.ldap
                    .with_timeout(TIMEOUT)
                    .with_controls(controls)
                    .delete(dn)
                    .await
            }
            Change::ModDn {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
                expected,
            } => {
                crate::dn::renamed(dn, new_rdn, new_superior.as_deref())?;
                let original = expected
                    .as_ref()
                    .ok_or("Rename requires a source snapshot; load and preview it first")?;
                let current = self.read_snapshot(dn, &AtomicBool::new(false)).await?;
                if !crate::dn::within(&original.dn, dn)?
                    || !crate::dn::within(dn, &original.dn)?
                    || !original.has_same_attributes(&current)
                    || !crate::dn::within(&current.dn, dn)?
                    || !crate::dn::within(dn, &current.dn)?
                {
                    return Err(
                        "Entry changed on the server; reload and review the rename again".into(),
                    );
                }
                self.ldap
                    .with_timeout(TIMEOUT)
                    .with_controls(controls)
                    .modifydn(dn, new_rdn, *delete_old_rdn, new_superior.as_deref())
                    .await
            }
            Change::Modify { dn, changes } => {
                let mut mods = Vec::new();
                for c in changes {
                    let (name, values) = match c {
                        AttributeChange::Add(a, v)
                        | AttributeChange::Replace(a, v)
                        | AttributeChange::Delete(a, v) => (a, v),
                    };
                    if operational_attribute(name) {
                        return Err("Operational attribute is read-only".into());
                    }
                    let name = name.as_bytes().to_vec();
                    let values = values.iter().cloned().collect();
                    mods.push(match c {
                        AttributeChange::Add(..) => Mod::Add(name, values),
                        AttributeChange::Replace(..) => Mod::Replace(name, values),
                        AttributeChange::Delete(..) => Mod::Delete(name, values),
                    });
                }
                self.ldap
                    .with_timeout(TIMEOUT)
                    .with_controls(controls)
                    .modify(dn, mods)
                    .await
            }
        }
        .map_err(network_error)?;
        check(result)
    }
}
// Deliberately no Debug: a queued request may contain a password or directory data.
pub enum Request {
    DirectoryReport(crate::report::Request),
    CredentialStatus,
    Connect(Profile, Zeroizing<String>, bool),
    Disconnect,
    Page {
        key: crate::page_cache::Key,
        query: Query,
        size: u16,
        cursor: Option<Box<Cursor>>,
        seek: Option<u32>,
        reset: bool,
        cancelled: Arc<AtomicBool>,
        release: Vec<Cursor>,
    },
    CloseCursors(Vec<Cursor>),
    Read(String),
    Schema(String),
    PrepareChanges {
        changes: Vec<Change>,
        cancelled: Arc<AtomicBool>,
    },
    /// Fetch full `*`/`+` snapshots for each change DN, then stage with those baselines.
    PrepareBatch {
        changes: Vec<Change>,
        cancelled: Arc<AtomicBool>,
    },
    CopySubtree {
        source: String,
        target: String,
        cancelled: Arc<AtomicBool>,
    },
    Apply {
        changes: Vec<Change>,
        /// Single-entry optimistic snapshot (inline edit / rename drafts).
        expected: Option<Entry>,
        /// Per-DN snapshots for batch ops (`src/batch.rs` PlannedChange.expected).
        expected_entries: Vec<Entry>,
        /// Session request policy (admin controls + alias/referral) for this apply.
        policy: crate::controls::RequestPolicy,
    },
    SaveProfiles(std::path::PathBuf, Vec<Profile>, Option<String>),
    ForgetPassword(
        Profile,
        Option<(std::path::PathBuf, Vec<Profile>, Option<String>)>,
    ),
    DeleteProfile {
        profile: Profile,
        remove_credential: bool,
        save: Option<(std::path::PathBuf, Vec<Profile>, Option<String>)>,
    },
}
pub enum Response {
    CredentialStatus(Result<(), String>),
    Connected(Vec<String>, crate::tls_observer::Capture),
    ConnectFailed(String, crate::tls_observer::Capture),
    Disconnected,
    /// The original outcome is retained (including partial-write counts).
    ConnectionReset(Box<Response>),
    Page(crate::page_cache::Key, Query, u16, Box<Page>, bool),
    Closed,
    Read(Entry),
    Schema(Vec<Entry>),
    CopyStaged(Vec<Change>),
    ChangesPrepared(Vec<Change>),
    /// Batch plan with full-entry optimistic snapshots (one per change DN).
    BatchPrepared {
        changes: Vec<Change>,
        expected_entries: Vec<Entry>,
    },
    Applied(usize),
    ApplyFailed {
        applied: usize,
        error: String,
    },
    Saved,
    PasswordForgotten {
        id: uuid::Uuid,
        removed: bool,
    },
    ProfileDeleted {
        id: uuid::Uuid,
        removed_credential: bool,
    },
    Error(String),
}
pub struct Worker {
    pub sender: std::sync::mpsc::SyncSender<(u64, Request)>,
    pub receiver: std::sync::mpsc::Receiver<(u64, Response)>,
}
impl Worker {
    pub fn start(ctx: eframe::egui::Context) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Request)>(4);
        let (result_tx, result_rx) = std::sync::mpsc::sync_channel(4);
        std::thread::spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            runtime.block_on(async move {
                let mut directory: Option<Directory> = None;
                while let Ok((generation, request)) = rx.recv() {
                    if let Request::DirectoryReport(request) = request {
                        let report = if let Some(directory) = directory.as_mut() {
                            directory.directory_report(&request).await
                        } else {
                            let mut report = crate::report::Report::new(request.label.clone(), 0);
                            let mut section = crate::report::Section::new(
                                "identity",
                                "Server identity / RootDSE",
                            );
                            section.state = crate::report::State::Error;
                            section
                                .notes
                                .push("Connection is no longer available".into());
                            report.sections.push(section);
                            report
                        };
                        let _ = request.reply.send(crate::report::Reply {
                            request_id: request.request_id,
                            tab_id: request.tab_id,
                            generation,
                            report,
                        });
                        ctx.request_repaint();
                        continue;
                    }
                    let mut result = execute(&mut directory, request)
                        .await
                        .unwrap_or_else(Response::Error);
                    if directory.as_ref().is_some_and(|d| !d.usable) {
                        drop(directory.take()); // Drop aborts the wedged LDAP driver; do not await Unbind.
                        result = Response::ConnectionReset(Box::new(result));
                    }
                    if result_tx.send((generation, result)).is_err() {
                        break;
                    }
                    ctx.request_repaint();
                }
                if let Some(mut d) = directory {
                    d.disconnect().await;
                }
            });
        });
        Self {
            sender: tx,
            receiver: result_rx,
        }
    }
}
async fn execute(directory: &mut Option<Directory>, request: Request) -> Result<Response, String> {
    match request {
        Request::CredentialStatus => Ok(Response::CredentialStatus(
            crate::profiles::credential_status(),
        )),
        Request::Connect(p, mut password, remember) => {
            if let Some(mut d) = directory.take() {
                d.disconnect().await;
            }
            if p.bind_dn.trim().is_empty() && (!password.is_empty() || remember || p.password_saved)
            {
                return Err(BLANK_BIND_DN_WITH_PASSWORD.into());
            }
            if !p.bind_dn.is_empty() && password.is_empty() {
                *password = crate::profiles::saved_password(&p)?;
            }
            let (mut d, capture_slot) = match Directory::connect_observed(&p, &password).await {
                Ok((directory, capture)) => (directory, capture),
                Err((error, capture)) => {
                    return Ok(Response::ConnectFailed(error, capture));
                }
            };
            let roots = if p.base_dn.is_empty() {
                d.read("").await?.values("namingContexts")
            } else {
                vec![p.base_dn.clone()]
            };
            if remember && !p.bind_dn.is_empty() {
                crate::profiles::credential(&p)?
                    .set_password(&password)
                    .map_err(|_| "Connected, but credential storage failed; connection closed")?;
            }
            *directory = Some(d);
            Ok(Response::Connected(roots, capture_slot))
        }
        Request::CloseCursors(cursors) => {
            if let Some(d) = directory {
                for cursor in cursors {
                    d.close_cursor(cursor).await;
                    if !d.usable {
                        break;
                    }
                }
            }
            Ok(Response::Closed)
        }
        Request::Disconnect => {
            if let Some(mut d) = directory.take() {
                d.disconnect().await;
            }
            Ok(Response::Disconnected)
        }
        Request::SaveProfiles(path, profiles, theme) => {
            crate::profiles::save_with_theme(&path, &profiles, theme.as_deref())?;
            Ok(Response::Saved)
        }
        Request::ForgetPassword(profile, save) => {
            let removed = crate::profiles::delete_saved_password(&profile)?;
            if let Some((path, profiles, theme)) = save {
                crate::profiles::save_with_theme(&path, &profiles, theme.as_deref())?;
            }
            Ok(Response::PasswordForgotten {
                id: profile.id,
                removed,
            })
        }
        Request::DeleteProfile {
            profile,
            remove_credential,
            save,
        } => {
            let removed_credential = if remove_credential && !profile.bind_dn.is_empty() {
                crate::profiles::delete_saved_password(&profile)?
            } else {
                false
            };
            if let Some((path, profiles, theme)) = save {
                crate::profiles::save_with_theme(&path, &profiles, theme.as_deref())?;
            }
            Ok(Response::ProfileDeleted {
                id: profile.id,
                removed_credential,
            })
        }
        other => {
            let Some(d) = directory.as_mut() else {
                return Ok(Response::ConnectionReset(Box::new(Response::Error(
                    CONNECTION_RESET.into(),
                ))));
            };
            match other {
                Request::Page {
                    key,
                    query,
                    size,
                    cursor,
                    seek,
                    reset,
                    cancelled,
                    release,
                } => {
                    for cursor in release {
                        d.close_cursor(cursor).await;
                        if !d.usable {
                            break;
                        }
                    }
                    let page = d
                        .page(&query, size, cursor.as_deref(), seek, &cancelled)
                        .await?;
                    Ok(Response::Page(key, query, size, Box::new(page), reset))
                }
                Request::Read(dn) => Ok(Response::Read(d.read(&dn).await?)),
                Request::Schema(base) => Ok(Response::Schema(d.schema(&base).await?)),
                Request::PrepareChanges { changes, cancelled } => Ok(Response::ChangesPrepared(
                    d.prepare_changes_with_cancel(changes, &cancelled).await?,
                )),
                Request::PrepareBatch { changes, cancelled } => {
                    let dns: Vec<String> = changes.iter().map(|c| c.dn().to_string()).collect();
                    let expected_entries = d.prepare_batch_expected(&dns, &cancelled).await?;
                    Ok(Response::BatchPrepared {
                        changes,
                        expected_entries,
                    })
                }
                Request::CopySubtree {
                    source,
                    target,
                    cancelled,
                } => Ok(Response::CopyStaged(
                    d.copy_subtree(&source, &target, &cancelled).await?,
                )),
                Request::Apply {
                    changes,
                    expected,
                    expected_entries,
                    policy,
                } => Ok(
                    match d
                        .apply_changes_detailed(
                            &changes,
                            expected.as_ref(),
                            &expected_entries,
                            policy,
                        )
                        .await
                    {
                        Ok(count) => Response::Applied(count),
                        Err(failure) => Response::ApplyFailed {
                            applied: failure.applied,
                            error: failure.error,
                        },
                    },
                ),
                _ => unreachable!(),
            }
        }
    }
}
