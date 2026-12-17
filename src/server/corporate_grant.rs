use hbb_common::{
    base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine},
    log,
    sodiumoxide::crypto::{auth::hmacsha256, hash::sha256, sign},
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

use super::connection::CorporateDenial;

const ISSUER: &str = "yesdesk-management";
const AUDIENCE: &str = "yesdesk-corporate-endpoint";
const TOKEN_TYPE: &str = "yesdesk-session-grant+jwt";
const MAX_LIFETIME: u64 = 30;
const MAX_CLOCK_SKEW: u64 = 5;

#[derive(Clone)]
pub(super) struct Transport {
    pub(super) binding: hmacsha256::Tag,
    pub(super) endpoint_key: [u8; 32],
}

impl Transport {
    fn connection_id(&self) -> Uuid {
        let mut bytes = [0; 16];
        bytes.copy_from_slice(&self.binding.as_ref()[..16]);
        Uuid::from_bytes(bytes)
    }
}

struct Trust {
    device: Uuid,
    yesdesk_id: String,
    management_key: sign::PublicKey,
    consent: bool,
    unattended: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Consent,
    Unattended,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Consent => "consent",
            Self::Unattended => "unattended",
        }
    }

    fn allowed(self, trust: &Trust) -> bool {
        match self {
            Self::Consent => trust.consent,
            Self::Unattended => trust.unattended,
        }
    }
}

fn valid_operator(operator: &str) -> bool {
    (3..=64).contains(&operator.len())
        && operator
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn epoch() -> Result<u64, CorporateDenial> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|now| now.as_secs())
        .map_err(|_| CorporateDenial::EndpointVerificationUnavailable)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    jti: String,
    device: String,
    endpoint: String,
    endpoint_key: String,
    mode: Mode,
    yesdesk_id: Option<String>,
    managed: Option<bool>,
    windows_session: Option<String>,
    connection: String,
    handshake: String,
    iat: u64,
    exp: u64,
}

fn check_grant(
    grant: &str,
    transport: &Transport,
    trust: &Trust,
    now: u64,
) -> Result<Claims, CorporateDenial> {
    use CorporateDenial::*;
    if grant.len() > 2048 {
        return Err(InvalidGrant);
    }
    let (signed, signature) = grant.rsplit_once('.').ok_or(InvalidGrant)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| InvalidGrant)?;
    let signature = sign::Signature::from_bytes(&signature).map_err(|_| InvalidGrant)?;
    if !sign::verify_detached(&signature, signed.as_bytes(), &trust.management_key) {
        return Err(InvalidGrant);
    }
    let (header, payload) = signed.split_once('.').ok_or(InvalidGrant)?;
    let header = URL_SAFE_NO_PAD.decode(header).map_err(|_| InvalidGrant)?;
    let header: Header = serde_json::from_slice(&header).map_err(|_| InvalidGrant)?;
    if header.alg != "EdDSA" || header.typ != TOKEN_TYPE {
        return Err(InvalidGrant);
    }
    let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| InvalidGrant)?;
    let claims: Claims = serde_json::from_slice(&payload).map_err(|_| InvalidGrant)?;
    if claims.iss != ISSUER
        || claims.aud != AUDIENCE
        || !Uuid::parse_str(&claims.jti)
            .is_ok_and(|id| !id.is_nil() && id.to_string() == claims.jti)
        || !valid_operator(&claims.sub)
    {
        return Err(InvalidGrant);
    }
    if claims.iat > now.saturating_add(MAX_CLOCK_SKEW) {
        return Err(GrantClockSkew);
    }
    if claims.exp <= now || claims.exp <= claims.iat || claims.exp - claims.iat > MAX_LIFETIME {
        return Err(InvalidGrant);
    }
    let endpoint_key = hex::encode(transport.endpoint_key);
    if claims.device != trust.device.to_string()
        || claims.endpoint != hex::encode(sha256::hash(endpoint_key.as_bytes()).as_ref())
        || claims.endpoint_key != endpoint_key
        || claims.connection != transport.connection_id().to_string()
        || claims.handshake != hex::encode(transport.binding.as_ref())
    {
        return Err(GrantContextMismatch);
    }
    if !claims.mode.allowed(trust) {
        return Err(LocalPolicyDenied);
    }
    if claims.mode == Mode::Unattended
        && (claims.managed != Some(true)
            || claims.yesdesk_id.as_deref() != Some(trust.yesdesk_id.as_str()))
    {
        return Err(GrantContextMismatch);
    }
    Ok(claims)
}

#[cfg(windows)]
fn load_endpoint() -> Result<(Trust, reqwest::Url), CorporateDenial> {
    use winreg::{
        enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY},
        RegKey,
    };

    let unavailable = CorporateDenial::EndpointVerificationUnavailable;
    if !crate::is_server() || !crate::platform::is_root() {
        return Err(unavailable);
    }
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\YES Apart\YES Desk\CorporateSession",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .map_err(|_| unavailable)?;
    let device: String = key.get_value("DeviceId").map_err(|_| unavailable)?;
    let management_key: String = key
        .get_value("ManagementSigningKey")
        .map_err(|_| unavailable)?;
    let mut public_key = [0; 32];
    hex::decode_to_slice(management_key, &mut public_key).map_err(|_| unavailable)?;
    let trust = Trust {
        device: Uuid::parse_str(&device).map_err(|_| unavailable)?,
        yesdesk_id: hbb_common::config::Config::get_id(),
        management_key: sign::PublicKey(public_key),
        consent: key.get_value::<u32, _>("AllowConsent").unwrap_or(0) == 1,
        unattended: key.get_value::<u32, _>("ManagedBinding").unwrap_or(0) == 1,
    };
    let url: String = key.get_value("ManagementUrl").map_err(|_| unavailable)?;
    let url = reqwest::Url::parse(&url).map_err(|_| unavailable)?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(unavailable);
    }
    Ok((trust, url))
}

#[cfg(not(windows))]
fn load_endpoint() -> Result<(Trust, reqwest::Url), CorporateDenial> {
    Err(CorporateDenial::EndpointVerificationUnavailable)
}

#[derive(Serialize)]
struct Proof<'a> {
    operator: &'a str,
    mode: &'static str,
    connection_id: String,
    handshake: String,
    timestamp: u64,
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    windows_session: Option<&'a str>,
}

fn sign_proof<'a>(
    transport: &Transport,
    device: Uuid,
    operator: &'a str,
    mode: Mode,
    purpose: &str,
    grant: Option<&str>,
    windows_session: Option<&'a str>,
) -> Result<Proof<'a>, CorporateDenial> {
    use hbb_common::config::Config;
    let unavailable = CorporateDenial::EndpointVerificationUnavailable;
    let (secret, _) = Config::get_key_pair();
    let secret = sign::SecretKey::from_slice(&secret).ok_or(unavailable)?;
    if secret.public_key().0 != transport.endpoint_key {
        return Err(unavailable);
    }
    let mut proof = Proof {
        operator,
        mode: mode.as_str(),
        connection_id: transport.connection_id().to_string(),
        handshake: hex::encode(transport.binding.as_ref()),
        timestamp: epoch()?,
        signature: String::new(),
        windows_session,
    };
    let digest = grant
        .map(|token| hex::encode(sha256::hash(token.as_bytes()).as_ref()))
        .unwrap_or_default();
    let mut payload = format!(
        "YES Desk endpoint proof v1\n{purpose}\n{device}\n{}\n{}\n{}\n{}\n{}\n{digest}",
        proof.operator, proof.mode, proof.connection_id, proof.handshake, proof.timestamp
    );
    if let Some(session) = windows_session {
        payload.push('\n');
        payload.push_str(session);
    }
    proof.signature = hex::encode(sign::sign_detached(payload.as_bytes(), &secret).to_bytes());
    Ok(proof)
}

pub(super) struct Attempt {
    operator: String,
    mode: Mode,
    deadline: std::time::Instant,
    signed_session: Option<String>,
    #[cfg(windows)]
    windows_session: Option<crate::platform::CorporateWindowsSession>,
    #[cfg(windows)]
    switch_required: bool,
}

pub(super) struct Admission {
    pub(super) managed: bool,
    pub(super) operator: String,
    pub(super) grant_id: String,
    #[cfg(windows)]
    pub(super) console: Option<crate::platform::CorporateConsoleConsent>,
    pub(super) unattended: bool,
    pub(super) audit_grant: ActiveGrant,
    #[cfg(windows)]
    pub(super) windows_session: Option<crate::platform::CorporateWindowsSession>,
    #[cfg(windows)]
    pub(super) switch_required: bool,
}

pub(super) fn challenge(
    request: &hbb_common::message_proto::CorporateChallengeRequest,
    transport: &Transport,
) -> Result<(Attempt, hbb_common::message_proto::CorporateChallenge), CorporateDenial> {
    use CorporateDenial::*;
    let mode = match request.mode.as_str() {
        "consent" => Mode::Consent,
        "unattended" => Mode::Unattended,
        _ => return Err(InvalidGrant),
    };
    if !valid_operator(&request.operator) {
        return Err(InvalidGrant);
    }
    let (trust, _) = load_endpoint()?;
    if !mode.allowed(&trust) {
        return Err(LocalPolicyDenied);
    }
    if mode == Mode::Consent && !request.windows_session.is_empty() {
        return Err(GrantContextMismatch);
    }
    #[cfg(windows)]
    let windows_session = if mode == Mode::Unattended {
        let session = if request.windows_session.is_empty() {
            if crate::platform::corporate_rdp_in_use() {
                return Err(ActiveRemoteDesktop);
            }
            crate::platform::CorporateWindowsSession::select("console")
        } else {
            crate::platform::CorporateWindowsSession::select(&request.windows_session)
        }
        .ok_or(WindowsSessionUnavailable)?;
        Some(session)
    } else {
        None
    };
    #[cfg(windows)]
    let switch_required = windows_session.is_some_and(|session| !session.is_current());
    #[cfg(not(windows))]
    let switch_required = false;
    #[cfg(windows)]
    if switch_required && !request.allow_session_switch {
        return Err(if request.windows_session.is_empty() {
            EndpointAdmissionUnavailable
        } else {
            SessionSwitchPending
        });
    }
    #[cfg(windows)]
    let signed_session = if request.windows_session.is_empty() {
        None
    } else {
        windows_session.map(|session| session.signed_identity())
    };
    #[cfg(not(windows))]
    let signed_session: Option<String> = None;
    let proof = sign_proof(
        transport,
        trust.device,
        &request.operator,
        mode,
        "issue",
        None,
        signed_session.as_deref(),
    )?;
    let message = hbb_common::message_proto::CorporateChallenge {
        device_id: trust.device.to_string(),
        endpoint_key: transport.endpoint_key.to_vec().into(),
        issue_proof: serde_json::to_string(&proof).map_err(|_| InvalidGrant)?,
        session_switch_required: switch_required,
        ..Default::default()
    };
    Ok((
        Attempt {
            operator: request.operator.clone(),
            mode,
            deadline: std::time::Instant::now() + Duration::from_secs(MAX_LIFETIME),
            signed_session,
            #[cfg(windows)]
            windows_session,
            #[cfg(windows)]
            switch_required,
        },
        message,
    ))
}

fn redemption_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_native_tls()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
}

#[cfg(test)]
async fn redeem_json(
    client: &reqwest::Client,
    url: reqwest::Url,
    body: &impl Serialize,
) -> Result<(), CorporateDenial> {
    let response = client
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(|_| CorporateDenial::EndpointRedemptionUnavailable)?;
    redemption_status(response.status())
}

fn redemption_status(status: reqwest::StatusCode) -> Result<(), CorporateDenial> {
    match status.as_u16() {
        204 => Ok(()),
        403 | 409 => Err(CorporateDenial::EndpointRedemptionDenied),
        _ => Err(CorporateDenial::EndpointRedemptionUnavailable),
    }
}

pub(super) async fn redeem(
    grant: &str,
    transport: &Transport,
    attempt: Attempt,
) -> Result<Admission, CorporateDenial> {
    use CorporateDenial::*;
    let (trust, api) = load_endpoint()?;
    let claims = check_grant(grant, transport, &trust, epoch()?)?;
    if claims.sub != attempt.operator
        || claims.mode != attempt.mode
        || claims.windows_session != attempt.signed_session
        || std::time::Instant::now() >= attempt.deadline
    {
        return Err(GrantContextMismatch);
    }
    #[allow(unused_mut)]
    let mut active = ActiveGrant {
        device: trust.device,
        yesdesk_id: trust.yesdesk_id,
        operator: claims.sub.clone(),
        mode: claims.mode,
        #[cfg(windows)]
        terminal_admitted: false,
        #[cfg(windows)]
        terminal_beta_admitted: false,
        grant: grant.to_owned(),
        windows_session: claims.windows_session.clone(),
        management_key: trust.management_key,
        api,
        client: redemption_client()
            .build()
            .map_err(|_| EndpointRedemptionUnavailable)?,
    };
    let (operator_name, _terminal_admitted, _terminal_beta_admitted) = active.operator_identity(transport).await.map_err(|denial| {
        log::warn!("Corporate grant {} failed at identity: {:?}", claims.jti, denial);
        denial
    })?;
    #[cfg(windows)]
    {
        active.terminal_admitted = _terminal_admitted && claims.managed == Some(true);
        active.terminal_beta_admitted = _terminal_beta_admitted;
    }
    #[cfg(windows)]
    let console = if claims.mode == Mode::Consent {
        let remaining = claims
            .exp
            .saturating_sub(epoch()?)
            .saturating_sub(5)
            .min(20);
        if remaining == 0 {
            return Err(LocalConsentUnavailable);
        }
        let operator = operator_name.clone();
        let answer = hbb_common::tokio::task::spawn_blocking(move || {
            crate::platform::request_corporate_console_consent(&operator, remaining as u32)
        })
        .await
        .map_err(|_| LocalConsentUnavailable)?;
        Some(answer.ok_or(LocalConsentUnavailable)?)
    } else {
        let session = attempt
            .windows_session
            .ok_or(EndpointAdmissionUnavailable)?;
        if crate::platform::CorporateWindowsSession::find(session.id) != Some(session)
            || (!attempt.switch_required
                && crate::platform::corporate_service_desktop_state(session) != Some(true))
        {
            return Err(EndpointAdmissionUnavailable);
        }
        None
    };
    let (trust, _) = load_endpoint()?;
    check_grant(grant, transport, &trust, epoch()?)?;
    #[cfg(windows)]
    if console
        .as_ref()
        .is_some_and(|session| !session.still_current())
    {
        return Err(LocalConsentUnavailable);
    }
    active.check(transport, "redeem").await.map_err(|denial| {
        log::warn!("Corporate grant {} failed at redeem: {:?}", claims.jti, denial);
        denial
    })?;
    let (trust, _) = load_endpoint()?;
    check_grant(grant, transport, &trust, epoch()?)?;
    #[cfg(windows)]
    if console
        .as_ref()
        .is_some_and(|session| !session.still_current())
    {
        return Err(LocalConsentUnavailable);
    }
    if std::time::Instant::now() >= attempt.deadline {
        return Err(InvalidGrant);
    }
    Ok(Admission {
        operator: operator_name,
        grant_id: claims.jti,
        managed: claims.managed == Some(true),
        #[cfg(windows)]
        console,
        unattended: claims.mode == Mode::Unattended,
        audit_grant: active,
        #[cfg(windows)]
        windows_session: attempt.windows_session,
        #[cfg(windows)]
        switch_required: attempt.switch_required,
    })
}

pub(super) struct ActiveGrant {
    device: Uuid,
    yesdesk_id: String,
    operator: String,
    mode: Mode,
    #[cfg(windows)]
    pub(super) terminal_admitted: bool,
    #[cfg(windows)]
    pub(super) terminal_beta_admitted: bool,
    grant: String,
    windows_session: Option<String>,
    management_key: sign::PublicKey,
    api: reqwest::Url,
    client: reqwest::Client,
}

fn log_endpoint_http_failure(purpose: &str, error: &reqwest::Error) -> CorporateDenial {
    let reason = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect_or_tls"
    } else {
        "http_transport"
    };
    log::warn!("Corporate Management request failed: stage={purpose} reason={reason}");
    CorporateDenial::EndpointRedemptionUnavailable
}

#[cfg(windows)]
#[derive(Deserialize)]
pub(super) struct TerminalIdentity {
    pub(super) sid: String,
    pub(super) login: String,
}

impl ActiveGrant {
    pub(super) async fn check(
        &self,
        transport: &Transport,
        purpose: &str,
    ) -> Result<(), CorporateDenial> {
        use CorporateDenial::*;
        let request = self.request(transport, purpose)?;
        let response = request
            .send()
            .await
            .map_err(|error| log_endpoint_http_failure(purpose, &error))?;
        redemption_status(response.status())
    }

    pub(super) async fn file_entitlement(
        &self,
        transport: &Transport,
    ) -> Result<bool, CorporateDenial> {
        let response = self
            .request(transport, "status")?
            .send()
            .await
            .map_err(|error| log_endpoint_http_failure("status", &error))?;
        redemption_status(response.status())?;
        Ok(response
            .headers()
            .get("X-Yesdesk-Session-Files")
            .is_some_and(|value| value.as_bytes() == b"1"))
    }

    #[cfg(windows)]
    pub(super) async fn terminal_identity(
        &self, transport: &Transport, beta: bool,
    ) -> Result<TerminalIdentity, CorporateDenial> {
        let purpose = if beta { "terminal-beta-open" } else { "terminal-open" };
        let response = self.request(transport, purpose)?
            .send()
            .await
            .map_err(|error| log_endpoint_http_failure(purpose, &error))?;
        match response.status().as_u16() {
            200 => response.json::<TerminalIdentity>().await
                .map_err(|_| CorporateDenial::EndpointRedemptionUnavailable),
            403 | 409 => Err(CorporateDenial::EndpointRedemptionDenied),
            _ => Err(CorporateDenial::EndpointRedemptionUnavailable),
        }
    }

    async fn operator_identity(&self, transport: &Transport) -> Result<(String, bool, bool), CorporateDenial> {
        use CorporateDenial::*;
        #[derive(Deserialize)]
        struct Identity {
            login: String,
            display_name: String,
            #[serde(default)]
            windows_terminal: bool,
            #[serde(default)]
            windows_terminal_beta: bool,
        }

        let response = self
            .request(transport, "identity")?
            .send()
            .await
            .map_err(|error| log_endpoint_http_failure("identity", &error))?;
        match response.status().as_u16() {
            200 => {
                let identity: Identity = response
                    .json()
                    .await
                    .map_err(|_| EndpointRedemptionUnavailable)?;
                let valid = valid_operator(&identity.login)
                    && (1..=128).contains(&identity.display_name.chars().count())
                    && !identity.display_name.chars().any(char::is_control);
                if !valid {
                    return Err(EndpointRedemptionUnavailable);
                }
                Ok((if identity.login == identity.display_name {
                    identity.login
                } else {
                    format!("{} · {}", identity.display_name, identity.login)
                }, identity.windows_terminal, identity.windows_terminal_beta))
            }
            // The previous Management API has no identity lookup.
            404 | 405 => Ok((self.operator.clone(), false, false)),
            403 | 409 => Err(EndpointRedemptionDenied),
            _ => Err(EndpointRedemptionUnavailable),
        }
    }

    fn request(
        &self,
        transport: &Transport,
        purpose: &str,
    ) -> Result<reqwest::RequestBuilder, CorporateDenial> {
        use CorporateDenial::*;
        let (trust, mut api) = load_endpoint()?;
        if trust.device != self.device
            || trust.yesdesk_id != self.yesdesk_id
            || trust.management_key != self.management_key
            || api != self.api
            || !self.mode.allowed(&trust)
        {
            return Err(LocalPolicyDenied);
        }
        api.path_segments_mut()
            .map_err(|_| EndpointRedemptionUnavailable)?
            .pop_if_empty()
            .extend([
                "v2",
                "devices",
                &self.device.to_string(),
                "session-grants",
                purpose,
            ]);
        #[derive(Serialize)]
        struct Redemption<'a> {
            #[serde(flatten)]
            proof: Proof<'a>,
            grant: &'a str,
        }
        let proof = sign_proof(
            transport,
            trust.device,
            &self.operator,
            self.mode,
            purpose,
            Some(&self.grant),
            self.windows_session.as_deref(),
        )?;
        Ok(self.client.post(api).json(&Redemption {
            proof,
            grant: &self.grant,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use serde_json::json;

    #[hbb_common::tokio::test]
    #[ignore = "run with enterprise/management/test_redemption_https.py"]
    async fn redemption_uses_verified_https_and_requires_204() {
        use CorporateDenial::*;
        let base = std::env::var("YESDESK_TEST_REDEMPTION_URL").unwrap();
        let ca = std::fs::read(std::env::var_os("YESDESK_TEST_REDEMPTION_CA").unwrap()).unwrap();
        let body = json!({"grant": "test-http-transport"});
        let trusted = redemption_client()
            .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
            .build()
            .unwrap();
        let untrusted = redemption_client().build().unwrap();

        for (path, outcome) in [
            ("204", Ok(())),
            ("403", Err(EndpointRedemptionDenied)),
            ("409", Err(EndpointRedemptionDenied)),
            ("503", Err(EndpointRedemptionUnavailable)),
            ("302", Err(EndpointRedemptionUnavailable)),
            ("timeout", Err(EndpointRedemptionUnavailable)),
        ] {
            let url = reqwest::Url::parse(&format!("{base}/{path}")).unwrap();
            assert_eq!(redeem_json(&trusted, url, &body).await, outcome, "{path}");
        }
        let url = reqwest::Url::parse(&format!("{base}/204")).unwrap();
        assert_eq!(
            redeem_json(&untrusted, url, &body).await,
            Err(EndpointRedemptionUnavailable)
        );
        let unavailable = std::env::var("YESDESK_TEST_REDEMPTION_UNAVAILABLE")
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            redeem_json(&trusted, unavailable, &body).await,
            Err(EndpointRedemptionUnavailable)
        );
    }

    #[test]
    fn signed_grant_requires_current_bound_context_and_local_policy() {
        hbb_common::sodiumoxide::init().unwrap();
        let (pk, sk) = sign::gen_keypair();
        let mut trust = Trust {
            device: Uuid::from_bytes([1; 16]),
            yesdesk_id: "12345678".to_owned(),
            management_key: pk,
            consent: true,
            unattended: false,
        };
        let transport = Transport {
            binding: hmacsha256::Tag([3; 32]),
            endpoint_key: [4; 32],
        };
        let mut claims = json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": "lab-operator",
            "jti": Uuid::from_bytes([5; 16]).to_string(), "device": trust.device.to_string(),
            "endpoint": hex::encode(sha256::hash(hex::encode(transport.endpoint_key).as_bytes()).as_ref()),
            "endpoint_key": hex::encode(transport.endpoint_key),
            "mode": "consent", "connection": Uuid::from_bytes([3; 16]).to_string(),
            "handshake": hex::encode(transport.binding.as_ref()), "iat": 100u64, "exp": 120u64,
        });
        let sign_grant = |claims: &serde_json::Value| {
            let header = json!({ "alg": "EdDSA", "typ": TOKEN_TYPE });
            let signed = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            let signature = sign::sign_detached(signed.as_bytes(), &sk);
            format!(
                "{}.{}",
                signed,
                URL_SAFE_NO_PAD.encode(signature.to_bytes())
            )
        };
        let grant = sign_grant(&claims);
        assert_eq!(
            check_grant(&grant, &transport, &trust, 105).map(drop),
            Ok(())
        );
        assert_eq!(
            check_grant(&grant, &transport, &trust, 120).map(drop),
            Err(CorporateDenial::InvalidGrant)
        );
        assert_eq!(
            check_grant(&grant, &transport, &trust, 96).map(drop),
            Ok(())
        );
        assert_eq!(
            check_grant(&grant, &transport, &trust, 94).map(drop),
            Err(CorporateDenial::GrantClockSkew)
        );
        let corrupted = format!(
            "{}.{}",
            grant.rsplit_once('.').unwrap().0,
            URL_SAFE_NO_PAD.encode([0; 64])
        );
        assert_eq!(
            check_grant(&corrupted, &transport, &trust, 105).map(drop),
            Err(CorporateDenial::InvalidGrant)
        );
        let wrong = Transport {
            binding: hmacsha256::Tag([6; 32]),
            ..transport
        };
        assert_eq!(
            check_grant(&grant, &wrong, &trust, 105).map(drop),
            Err(CorporateDenial::GrantContextMismatch)
        );
        claims["mode"] = json!("unattended");
        assert_eq!(
            check_grant(&sign_grant(&claims), &transport, &trust, 105).map(drop),
            Err(CorporateDenial::LocalPolicyDenied)
        );
        trust.unattended = true;
        claims["yesdesk_id"] = json!("87654321");
        assert_eq!(
            check_grant(&sign_grant(&claims), &transport, &trust, 105).map(drop),
            Err(CorporateDenial::GrantContextMismatch)
        );
        claims["yesdesk_id"] = json!("12345678");
        assert_eq!(
            check_grant(&sign_grant(&claims), &transport, &trust, 105).map(drop),
            Err(CorporateDenial::GrantContextMismatch)
        );
        claims["managed"] = json!(true);
        assert_eq!(
            check_grant(&sign_grant(&claims), &transport, &trust, 105).map(drop),
            Ok(())
        );
        claims["mode"] = json!("consent");
        trust.consent = false;
        assert_eq!(
            check_grant(&grant, &transport, &trust, 105).map(drop),
            Err(CorporateDenial::LocalPolicyDenied)
        );
    }
}
