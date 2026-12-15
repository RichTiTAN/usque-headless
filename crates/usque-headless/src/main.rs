// usque-headless: engine-only WARP MASQUE SOCKS5 for CrimsonX.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};

use usque_core::{
    ConsumerRegistrationClient, DnsMode, EndpointPin, EndpointSelection, FrontendSettings,
    IdentityProvider, IpPolicy, MAX_MASQUE_CONNECTIONS, MasqueKeyPair, OperatingMode, Profile,
    RegistrationOptions, TransportPolicy, WarpIdentity,
};
use usque_transport::{
    DirectEgressLease, MasqueTlsIdentity, PhysicalSocketPurpose, PreparedTcpSocket, Socks5Runtime,
    SocketHandle, SocketProtector,
};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum MasqueMode {
    Auto,
    H2,
    H3,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FamilyMode {
    Auto,
    V4,
    V6,
    PreferV4,
    PreferV6,
}

#[derive(Debug, Parser)]
#[command(name = "usque-headless")]
struct Args {
    #[arg(long, value_enum, default_value_t = MasqueMode::Auto)]
    masque: MasqueMode,
    #[arg(long, default_value = "127.0.0.1:1080")]
    bind: SocketAddr,
    #[arg(long, default_value = "chatgpt.com")]
    sni: String,
    #[arg(long)]
    endpoint: Option<SocketAddr>,
    /// Bind every MASQUE endpoint socket to this local adapter address.
    #[arg(long)]
    bind_ip: Vec<IpAddr>,
    /// Parallel MASQUE connections multiplexed by the engine (1-8).
    #[arg(long, default_value_t = 1)]
    connections: u8,
    #[arg(long, value_enum, default_value_t = FamilyMode::Auto)]
    family: FamilyMode,
    #[arg(long, default_value_t = 1280)]
    mtu: u16,
    #[arg(long, default_value = "usque-identity.json")]
    identity: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    private_key: String,
    endpoint_pin: String,
    device_id: String,
    access_token: String,
    license: Option<String>,
    ipv4: String,
    ipv6: String,
}

fn load_identity(path: &PathBuf) -> Result<WarpIdentity, Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string(path)?;
    let stored: StoredIdentity = serde_json::from_str(&text)?;
    let key = MasqueKeyPair::from_base64_sec1(&stored.private_key)?;
    let pin_der = B64.decode(stored.endpoint_pin.as_bytes())?;
    let pin = EndpointPin::from_spki_der(&pin_der)?;
    let identity = WarpIdentity::from_secure_records(
        key,
        pin,
        stored.device_id,
        stored.access_token,
        stored.license,
        IdentityProvider::Consumer,
        None,
        stored.ipv4.parse()?,
        stored.ipv6.parse()?,
    )?;
    Ok(identity)
}

async fn register_identity(path: &PathBuf) -> Result<WarpIdentity, Box<dyn std::error::Error>> {
    let client = ConsumerRegistrationClient::new()?;
    let options = RegistrationOptions {
        terms_accepted: true,
        device_name: Some("CrimsonX".to_string()),
        ..RegistrationOptions::default()
    };
    let identity = client.register(&options).await?;
    let private_der = identity.key_pair.private_sec1_der()?;
    let private_key = B64.encode(private_der.as_slice());
    let endpoint_pin = B64.encode(identity.endpoint_pin.spki_der());
    let stored = StoredIdentity {
        private_key,
        endpoint_pin,
        device_id: identity.device_id().to_string(),
        access_token: identity.access_token().to_string(),
        license: identity.license().map(|value| value.to_string()),
        ipv4: identity.assigned_ipv4.to_string(),
        ipv6: identity.assigned_ipv6.to_string(),
    };
    std::fs::write(path, serde_json::to_vec_pretty(&stored)?)?;
    Ok(identity)
}

fn transport_policy(mode: MasqueMode) -> TransportPolicy {
    match mode {
        MasqueMode::H2 => TransportPolicy::Http2,
        MasqueMode::H3 => TransportPolicy::Http3,
        MasqueMode::Auto => TransportPolicy::Auto,
    }
}

fn ip_policy(family: FamilyMode) -> IpPolicy {
    match family {
        FamilyMode::V4 => IpPolicy::Ipv4Only,
        FamilyMode::V6 => IpPolicy::Ipv6Only,
        FamilyMode::PreferV4 => IpPolicy::PreferIpv4,
        FamilyMode::PreferV6 => IpPolicy::PreferIpv6,
        FamilyMode::Auto => IpPolicy::Auto,
    }
}

fn build_profile(args: &Args) -> Result<Profile, Box<dyn std::error::Error>> {
    let mut profile = Profile::default();
    profile.id = uuid::Uuid::new_v4();
    profile.name = "headless".to_string();
    profile.mode = OperatingMode::Socks5;
    profile.frontends = FrontendSettings {
        tunnel: false,
        socks5: true,
        http: false,
    };
    profile.transport = transport_policy(args.masque);
    profile.ip_policy = ip_policy(args.family);
    profile.mtu = args.mtu;
    profile.dns_mode = DnsMode::Tunnel;
    profile.proxy.socks5_listeners = vec![args.bind];
    profile.proxy.http_listeners = Vec::new();
    profile.proxy.system_proxy = false;
    profile.masque_connections = args.connections.clamp(1, MAX_MASQUE_CONNECTIONS);
    profile.endpoint.sni = args.sni.trim().to_string();
    if let Some(endpoint) = args.endpoint {
        match endpoint.ip() {
            IpAddr::V4(address) => profile.endpoint.ipv4 = address,
            IpAddr::V6(address) => profile.endpoint.ipv6 = address,
        }
        profile.endpoint.port = endpoint.port();
        profile.endpoint.selection = EndpointSelection::Custom;
    }
    profile.validate()?;
    Ok(profile)
}

/// Binds every endpoint socket to the selected physical adapter so the MASQUE
/// transport cannot leave through the default route. The loopback SOCKS
/// listeners are bound separately and are not affected.
struct EndpointSocketBinder {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

impl EndpointSocketBinder {
    fn new(sources: &[IpAddr]) -> Self {
        let mut v4 = None;
        let mut v6 = None;
        for source in sources {
            match source {
                IpAddr::V4(address) => v4 = Some(*address),
                IpAddr::V6(address) => v6 = Some(*address),
            }
        }
        Self { v4, v6 }
    }

    fn bound(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }

    fn source_for(&self, remote: SocketAddr) -> Option<IpAddr> {
        if remote.is_ipv4() {
            self.v4.map(IpAddr::V4)
        } else {
            self.v6.map(IpAddr::V6)
        }
    }

    fn local_for(&self, remote: SocketAddr) -> Result<Option<SocketAddr>, String> {
        if !self.bound() {
            return Ok(None);
        }
        ok_or_unbound(remote, self.source_for(remote))
    }
}

fn ok_or_unbound(remote: SocketAddr, source: Option<IpAddr>) -> Result<Option<SocketAddr>, String> {
    match source {
        Some(address) => Ok(Some(SocketAddr::new(address, 0))),
        None => Err(format!(
            "ADAPTER_FAMILY_UNAVAILABLE: no bound {} address for {remote}",
            if remote.is_ipv4() { "IPv4" } else { "IPv6" }
        )),
    }
}

#[async_trait]
impl SocketProtector for EndpointSocketBinder {
    fn protect(&self, _socket: SocketHandle) -> Result<(), String> {
        Ok(())
    }

    async fn prepare_tcp(
        &self,
        remote: SocketAddr,
        _purpose: PhysicalSocketPurpose,
        generation: u64,
    ) -> Result<(PreparedTcpSocket, DirectEgressLease), String> {
        let socket = if remote.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        }
        .map_err(|error| error.to_string())?;
        if let Some(local) = self.local_for(remote)? {
            socket.bind(local).map_err(|error| error.to_string())?;
        }
        Ok((
            PreparedTcpSocket::Unconnected(socket),
            DirectEgressLease::for_generation(generation),
        ))
    }

    async fn prepare_udp(
        &self,
        remote: SocketAddr,
        _purpose: PhysicalSocketPurpose,
        generation: u64,
    ) -> Result<(std::net::UdpSocket, DirectEgressLease), String> {
        let local = match self.local_for(remote)? {
            Some(local) => local,
            None if remote.is_ipv4() => SocketAddr::from(([0, 0, 0, 0], 0)),
            None => SocketAddr::from(([0u16; 8], 0)),
        };
        let socket = std::net::UdpSocket::bind(local).map_err(|error| error.to_string())?;
        socket
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        Ok((socket, DirectEgressLease::for_generation(generation)))
    }

    fn endpoint_family_available(&self, endpoint: SocketAddr) -> Option<bool> {
        self.bound().then(|| self.source_for(endpoint).is_some())
    }
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("usque-headless: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let identity = if args.identity.exists() {
        match load_identity(&args.identity) {
            Ok(identity) => identity,
            Err(error) => {
                eprintln!("usque-headless: identity unreadable ({error}); registering a new one");
                register_identity(&args.identity).await?
            }
        }
    } else {
        register_identity(&args.identity).await?
    };

    let profile = build_profile(&args)?;
    let tls_identity = MasqueTlsIdentity::from_warp_identity(&identity)?;
    let binder = Arc::new(EndpointSocketBinder::new(&args.bind_ip));
    if binder.bound() {
        let mut sources = Vec::with_capacity(2);
        if let Some(address) = binder.v4 {
            sources.push(address.to_string());
        }
        if let Some(address) = binder.v6 {
            sources.push(address.to_string());
        }
        println!(
            "binding MASQUE endpoint sockets to {}",
            sources.join(", ")
        );
    }
    let mut runtime =
        Socks5Runtime::start_with_protector(&profile, tls_identity, binder).await?;
    println!(
        "socks5 server listening on {} (connections {})",
        args.bind, profile.masque_connections
    );
    println!("tunnel validated");
    tokio::signal::ctrl_c().await?;
    runtime.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn v6(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn remote4() -> SocketAddr {
        "162.159.199.1:443".parse().unwrap()
    }

    fn remote6() -> SocketAddr {
        "[2606:4700:103::1]:443".parse().unwrap()
    }

    #[test]
    fn leaves_both_families_on_the_default_route_without_a_pick() {
        let binder = EndpointSocketBinder::new(&[]);
        assert!(!binder.bound());
        assert_eq!(binder.local_for(remote4()), Ok(None));
        assert_eq!(binder.local_for(remote6()), Ok(None));
        assert_eq!(binder.endpoint_family_available(remote4()), None);
        assert_eq!(binder.endpoint_family_available(remote6()), None);
    }

    #[test]
    fn binds_only_the_matching_family() {
        let binder = EndpointSocketBinder::new(&[v4("192.0.2.10")]);
        assert_eq!(
            binder.local_for(remote4()),
            Ok(Some("192.0.2.10:0".parse().unwrap()))
        );
        assert!(binder.local_for(remote6()).is_err());
        assert_eq!(binder.endpoint_family_available(remote4()), Some(true));
        assert_eq!(binder.endpoint_family_available(remote6()), Some(false));
    }

    #[test]
    fn binds_both_stacks_when_both_addresses_are_given() {
        let binder = EndpointSocketBinder::new(&[v4("192.0.2.10"), v6("2001:db8::10")]);
        assert_eq!(
            binder.local_for(remote4()),
            Ok(Some("192.0.2.10:0".parse().unwrap()))
        );
        assert_eq!(
            binder.local_for(remote6()),
            Ok(Some("[2001:db8::10]:0".parse().unwrap()))
        );
        assert_eq!(binder.endpoint_family_available(remote4()), Some(true));
        assert_eq!(binder.endpoint_family_available(remote6()), Some(true));
    }

    #[tokio::test]
    async fn refuses_unbound_family_sockets() {
        let binder = EndpointSocketBinder::new(&[v4("127.0.0.1")]);
        let local4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let local6: SocketAddr = "[::1]:443".parse().unwrap();
        let (socket, _lease) = binder
            .prepare_udp(local4, PhysicalSocketPurpose::Masque, 0)
            .await
            .unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), v4("127.0.0.1"));
        assert!(
            binder
                .prepare_udp(local6, PhysicalSocketPurpose::Masque, 0)
                .await
                .is_err()
        );
        assert!(
            binder
                .prepare_tcp(local6, PhysicalSocketPurpose::Masque, 0)
                .await
                .is_err()
        );
        assert!(
            binder
                .prepare_tcp(local4, PhysicalSocketPurpose::Masque, 0)
                .await
                .is_ok()
        );
    }
}
