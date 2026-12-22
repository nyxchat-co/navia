//! Bridges and unmanaged pluggable transports.
//!
//! Only `snowflake` (BSD-3-Clause) and `webtunnel` (MIT) are supported. obfs4 needs Lyrebird, which
//! carries GPL-3.0 files, and Nyx ships neither. The app starts the transports in-process and tells
//! Arti where each listens (`proxy_addr`, unmanaged). Arti never execs a binary: `managed-pts` is
//! not enabled, and `pt-client` alone gives unmanaged transports.

use std::net::SocketAddr;
use std::str::FromStr;

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, TorClientConfigBuilder};

use crate::error::TorError;

/// Built-in Snowflake bridge lines of Snowflake v2.15.4 (the version go-pt is built against),
/// verbatim. The first two are the `Bridge snowflake` lines of `client/torrc`: rendezvous through
/// the CDN77 domain front. The last two are the `# ampcache` lines of `client/README.md` (they are
/// commented out there, the comment mark is dropped): the same two bridges, rendezvous through the
/// AMP cache (`ampcache=`, broker URL and `front=` of their own), for networks where the CDN77
/// front is blocked. The broker, front domains and ICE servers of the CDN77 lines equal the
/// defaults of go-pt (`naviapt.DefaultSnowflakeConfig`), which go-pt's
/// `TestDefaultsMatchUpstreamTorrc` pins to that torrc. The arguments of a bridge line override
/// go-pt's defaults per connection, so these lines must follow the Snowflake version go-pt pins;
/// re-check them on every bump.
pub const BUILTIN_SNOWFLAKE_BRIDGE_LINES: &[&str] = &[
    "Bridge snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
    "Bridge snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
    "Bridge snowflake 192.0.2.5:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ front=www.google.com ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
    "Bridge snowflake 192.0.2.6:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ front=www.google.com ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443 utls-imitate=hellorandomizedalpn",
];

/// The built-in Snowflake bridge lines, to pass as `TorConfig::bridge_lines`.
///
/// Each entry is one `Bridge snowflake ...` line in the format Arti's configuration takes. The
/// list is compiled into the library, so it changes only with a new release. Never fails and does
/// not block.
#[uniffi::export]
#[must_use]
pub fn builtin_snowflake_bridge_lines() -> Vec<String> {
    BUILTIN_SNOWFLAKE_BRIDGE_LINES
        .iter()
        .map(|l| (*l).to_string())
        .collect()
}

const MAX_BRIDGE_LINES: usize = 32;
const MAX_BRIDGE_LINE_LEN: usize = 4096;

/// The pluggable transports the crate accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Transport {
    Snowflake,
    Webtunnel,
}

impl Transport {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Transport::Snowflake => "snowflake",
            Transport::Webtunnel => "webtunnel",
        }
    }

    /// Exact, case-sensitive match: PT names are case-sensitive in the PT spec.
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "snowflake" => Some(Transport::Snowflake),
            "webtunnel" => Some(Transport::Webtunnel),
            _ => None,
        }
    }
}

/// One PT endpoint exposed by the app's in-process PT host: a local SOCKS5 listener.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PtEndpoint {
    /// Transport name as it appears in bridge lines: `snowflake` or `webtunnel`.
    pub transport: String,
    /// Port of the PT's SOCKS5 listener on 127.0.0.1. Not 0.
    pub port: u16,
}

/// A bridge line that passed validation. `Debug` leaves out the address, fingerprint and settings.
#[derive(Clone)]
pub(crate) struct BridgeLine {
    transport: Transport,
    line: String,
}

impl std::fmt::Debug for BridgeLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeLine")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

/// Parse and vet one bridge line (`[Bridge] <transport> <addr:port> <fingerprint> [k=v ...]`).
///
/// Refused with `TorError::UnsupportedTransport`: any transport but snowflake and webtunnel,
/// and plain bridges (no transport). The remaining syntax is checked by Arti's own parser.
pub(crate) fn parse_bridge_line(raw: &str) -> Result<BridgeLine, TorError> {
    if raw.len() > MAX_BRIDGE_LINE_LEN
        || !raw.is_ascii()
        || raw.bytes().any(|b| b.is_ascii_control())
    {
        // Control characters include CR and LF: one entry is exactly one bridge.
        return Err(TorError::InvalidBridgeLine);
    }
    let mut tokens = raw.split_ascii_whitespace();
    let mut first = tokens.next().ok_or(TorError::InvalidBridgeLine)?;
    if first.eq_ignore_ascii_case("Bridge") {
        first = tokens.next().ok_or(TorError::InvalidBridgeLine)?;
    }
    if first.contains(':') || first.contains('[') || SocketAddr::from_str(first).is_ok() {
        // `addr:port fingerprint`: a plain bridge, which has no transport.
        return Err(TorError::UnsupportedTransport);
    }
    if first.is_empty()
        || first.len() > 32
        || !first
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(TorError::InvalidBridgeLine);
    }
    let transport = Transport::from_name(first).ok_or(TorError::UnsupportedTransport)?;
    // Syntax, address and fingerprint checks belong to Arti; its error text can echo the line, so
    // it is dropped here.
    BridgeConfigBuilder::from_str(raw.trim()).map_err(|_| TorError::InvalidBridgeLine)?;
    Ok(BridgeLine {
        transport,
        line: raw.trim().to_string(),
    })
}

/// The validated bridge setup of one session.
#[derive(Debug)]
pub(crate) struct BridgePlan {
    lines: Vec<BridgeLine>,
    endpoints: Vec<(Transport, u16)>,
}

impl BridgePlan {
    /// Validate bridge lines and PT endpoints.
    ///
    /// Endpoints are checked first (transport name, port, duplicates), then every line, then that
    /// each line's transport has an endpoint.
    pub(crate) fn new(lines: &[String], endpoints: &[PtEndpoint]) -> Result<Self, TorError> {
        let mut eps: Vec<(Transport, u16)> = Vec::new();
        for ep in endpoints {
            let transport =
                Transport::from_name(&ep.transport).ok_or(TorError::UnsupportedTransport)?;
            if ep.port == 0 || eps.iter().any(|(t, _)| *t == transport) {
                return Err(TorError::InvalidPtEndpoint);
            }
            eps.push((transport, ep.port));
        }
        if lines.len() > MAX_BRIDGE_LINES {
            return Err(TorError::InvalidBridgeLine);
        }
        let lines = lines
            .iter()
            .map(|l| parse_bridge_line(l))
            .collect::<Result<Vec<_>, _>>()?;
        if lines
            .iter()
            .any(|l| !eps.iter().any(|(t, _)| *t == l.transport))
        {
            return Err(TorError::MissingPtEndpoint);
        }
        Ok(Self {
            lines,
            endpoints: eps,
        })
    }

    /// Bridges are enabled exactly when the app supplied at least one bridge line.
    pub(crate) fn enabled(&self) -> bool {
        !self.lines.is_empty()
    }

    /// Write the bridge section of the Arti config: the enabled flag always, bridges and
    /// unmanaged transports (`proxy_addr` on 127.0.0.1) only when enabled.
    pub(crate) fn apply(&self, b: &mut TorClientConfigBuilder) -> Result<(), TorError> {
        b.bridges().enabled(BoolOrAuto::Explicit(self.enabled()));
        if !self.enabled() {
            return Ok(());
        }
        for line in &self.lines {
            let bridge = BridgeConfigBuilder::from_str(&line.line)
                .map_err(|_| TorError::InvalidBridgeLine)?;
            b.bridges().bridges().push(bridge);
        }
        for (transport, port) in &self.endpoints {
            let mut t = TransportConfigBuilder::default();
            t.protocols(vec![transport
                .name()
                .parse()
                .map_err(|_| TorError::InvalidPtEndpoint)?])
                .proxy_addr(SocketAddr::from(([127, 0, 0, 1], *port)));
            b.bridges().transports().push(t);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn webtunnel_line() -> String {
        format!(
            "Bridge webtunnel [2001:db8:7a1b:5ce2::42]:443 {FP} url=https://front.example.invalid/Xk3Fq9aPz7 ver=0.0.3"
        )
    }

    fn ep(transport: &str, port: u16) -> PtEndpoint {
        PtEndpoint {
            transport: transport.to_string(),
            port,
        }
    }

    #[test]
    fn accepts_snowflake_and_webtunnel() {
        for l in BUILTIN_SNOWFLAKE_BRIDGE_LINES {
            assert_eq!(
                parse_bridge_line(l).unwrap().transport,
                Transport::Snowflake
            );
        }
        assert_eq!(
            parse_bridge_line(&webtunnel_line()).unwrap().transport,
            Transport::Webtunnel
        );
        // The leading "Bridge" word is optional.
        let bare = webtunnel_line().replacen("Bridge ", "", 1);
        assert_eq!(
            parse_bridge_line(&bare).unwrap().transport,
            Transport::Webtunnel
        );
        assert_eq!(
            builtin_snowflake_bridge_lines().len(),
            BUILTIN_SNOWFLAKE_BRIDGE_LINES.len()
        );
    }

    #[test]
    fn builtin_lines_offer_the_amp_cache_rendezvous() {
        const ICE: &str = "ice=stun:stun.antisip.com:3478,stun:stun.epygi.com:3478,stun:stun.uls.co.za:3478,stun:stun.voipgate.com:3478,stun:stun.mixvoip.com:3478,stun:stun.nextcloud.com:3478,stun:stun.bethesda.net:3478,stun:stun.nextcloud.com:443";
        let amp_line = |addr: &str, fp: &str| {
            format!(
                "Bridge snowflake {addr}:80 {fp} fingerprint={fp} url=https://snowflake-broker.torproject.net/ ampcache=https://cdn.ampproject.org/ front=www.google.com {ICE} utls-imitate=hellorandomizedalpn"
            )
        };
        let lines = builtin_snowflake_bridge_lines();
        // The two CDN77 lines stay first, the two AMP cache lines follow, each verbatim.
        assert_eq!(lines.len(), 4);
        assert_eq!(
            lines[2],
            amp_line("192.0.2.5", "2B280B23E1107BB62ABFC40DDCC8824814F80A72")
        );
        assert_eq!(
            lines[3],
            amp_line("192.0.2.6", "8838024498816A039FCBBAB14E6F40A0843051FA")
        );
        assert_eq!(lines.iter().filter(|l| l.contains(" ampcache=")).count(), 2);
        for l in &lines[..2] {
            assert!(!l.contains("ampcache="), "{l}");
        }
        // The settings go through one SOCKS username and password: 510 bytes at most.
        for l in &lines {
            let settings = l
                .split_ascii_whitespace()
                .skip(4)
                .collect::<Vec<_>>()
                .join(";");
            assert!(settings.len() <= 510, "{} bytes", settings.len());
            assert!(l.len() <= MAX_BRIDGE_LINE_LEN);
        }
        // The plan takes all four lines with the one Snowflake endpoint.
        assert!(BridgePlan::new(&lines, &[ep("snowflake", 47001)])
            .unwrap()
            .enabled());
    }

    #[test]
    fn refuses_other_transports() {
        let obfs4 = format!("Bridge obfs4 192.0.2.5:443 {FP} cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0");
        let meek = format!("Bridge meek_lite 192.0.2.2:80 {FP} url=https://meek.example.invalid/ front=a.example.invalid");
        let upper = webtunnel_line().replacen("webtunnel", "Webtunnel", 1);
        let scramble = format!("scramblesuit 192.0.2.5:443 {FP}");
        let plain = format!("Bridge 192.0.2.5:443 {FP}");
        let plain_v6 = format!("[2001:db8::1]:443 {FP}");
        for l in [obfs4, meek, upper, scramble, plain, plain_v6] {
            assert_eq!(
                parse_bridge_line(&l).unwrap_err(),
                TorError::UnsupportedTransport,
                "{l}"
            );
        }
    }

    #[test]
    fn refuses_malformed_lines() {
        for l in [
            "",
            "   ",
            "Bridge",
            "snowflake",
            "snowflake not-an-address",
            "snowflake 192.0.2.3:80",
            "snowflake 192.0.2.3:80 NOT-A-FINGERPRINT",
            "sno-flake 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567",
            "snowflake \u{e9}",
        ] {
            assert!(
                matches!(
                    parse_bridge_line(l),
                    Err(TorError::InvalidBridgeLine | TorError::UnsupportedTransport)
                ),
                "{l:?}"
            );
        }
        // One entry, one bridge: a second line smuggled behind a newline is refused.
        let two = format!(
            "{}\n{}",
            BUILTIN_SNOWFLAKE_BRIDGE_LINES[0],
            webtunnel_line()
        );
        assert_eq!(
            parse_bridge_line(&two).unwrap_err(),
            TorError::InvalidBridgeLine
        );
        let huge = format!("{} {}", webtunnel_line(), "k=v ".repeat(2000));
        assert_eq!(
            parse_bridge_line(&huge).unwrap_err(),
            TorError::InvalidBridgeLine
        );
    }

    #[test]
    fn plan_enabled_only_with_bridge_lines() {
        let none = BridgePlan::new(&[], &[]).unwrap();
        assert!(!none.enabled());
        // Endpoints alone enable nothing.
        let eps_only = BridgePlan::new(&[], &[ep("snowflake", 47001)]).unwrap();
        assert!(!eps_only.enabled());
        let with =
            BridgePlan::new(&builtin_snowflake_bridge_lines(), &[ep("snowflake", 47001)]).unwrap();
        assert!(with.enabled());
    }

    #[test]
    fn plan_validates_endpoints() {
        let lines = builtin_snowflake_bridge_lines();
        assert_eq!(
            BridgePlan::new(&lines, &[]).unwrap_err(),
            TorError::MissingPtEndpoint
        );
        assert_eq!(
            BridgePlan::new(&lines, &[ep("webtunnel", 47002)]).unwrap_err(),
            TorError::MissingPtEndpoint
        );
        assert_eq!(
            BridgePlan::new(&lines, &[ep("obfs4", 47003)]).unwrap_err(),
            TorError::UnsupportedTransport
        );
        assert_eq!(
            BridgePlan::new(&lines, &[ep("snowflake", 0)]).unwrap_err(),
            TorError::InvalidPtEndpoint
        );
        assert_eq!(
            BridgePlan::new(&lines, &[ep("snowflake", 1), ep("snowflake", 2)]).unwrap_err(),
            TorError::InvalidPtEndpoint
        );
        // An obfs4 line is refused as such, endpoint or not.
        let obfs4 = vec![format!("obfs4 192.0.2.5:443 {FP} cert=AAAA iat-mode=0")];
        assert_eq!(
            BridgePlan::new(&obfs4, &[ep("snowflake", 47001)]).unwrap_err(),
            TorError::UnsupportedTransport
        );
        let too_many = vec![BUILTIN_SNOWFLAKE_BRIDGE_LINES[0].to_string(); MAX_BRIDGE_LINES + 1];
        assert_eq!(
            BridgePlan::new(&too_many, &[ep("snowflake", 1)]).unwrap_err(),
            TorError::InvalidBridgeLine
        );
    }

    #[test]
    fn plan_applies_to_an_arti_config() {
        let mut lines = builtin_snowflake_bridge_lines();
        lines.push(webtunnel_line());
        let plan =
            BridgePlan::new(&lines, &[ep("snowflake", 47001), ep("webtunnel", 47002)]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut b =
            TorClientConfigBuilder::from_directories(dir.path().join("s"), dir.path().join("c"));
        plan.apply(&mut b).unwrap();
        b.build().expect("Arti accepts the bridge section");
        let mut off =
            TorClientConfigBuilder::from_directories(dir.path().join("s"), dir.path().join("c"));
        BridgePlan::new(&[], &[]).unwrap().apply(&mut off).unwrap();
        off.build().expect("Arti accepts the empty bridge section");
    }

    #[test]
    fn debug_leaves_out_the_bridge() {
        let line = parse_bridge_line(&webtunnel_line()).unwrap();
        let shown = format!(
            "{line:?} {:?}",
            BridgePlan::new(&[webtunnel_line()], &[ep("webtunnel", 5)])
        );
        assert!(shown.contains("Webtunnel"));
        for secret in [FP, "2001:db8", "front.example", "Xk3Fq9aPz7"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}
