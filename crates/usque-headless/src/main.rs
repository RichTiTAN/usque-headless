// usque-headless: engine-only WARP MASQUE SOCKS5 for CrimsonX.

use std::net::{IpAddr, SocketAddr};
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
    #[arg(long, default_value = "speed.cloudflare.com")]
    sni: String,
    #[arg(long)]
    endpoint: Option<SocketAddr>,
    /// Bind every MASQUE endpoint socket to this local adapter address.
    #[arg(long)]
    bind_ip: Option<IpAddr>,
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
    source: Option<IpAddr>,
}

impl EndpointSocketBinder {
    fn local_for(&self, remote: SocketAddr) -> Option<SocketAddr> {
        let source = self.source?;
        (remote.is_ipv4() == source.is_ipv4()).then(|| SocketAddr::new(source, 0))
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
        if let Some(local) = self.local_for(remote) {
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
        let local = self.local_for(remote).unwrap_or_else(|| {
            if remote.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            }
        });
        let socket = std::net::UdpSocket::bind(local).map_err(|error| error.to_string())?;
        socket
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        Ok((socket, DirectEgressLease::for_generation(generation)))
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
    if let Some(ip) = args.bind_ip {
        println!("binding MASQUE endpoint sockets to {ip}");
    }
    let binder = Arc::new(EndpointSocketBinder {
        source: args.bind_ip,
    });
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
