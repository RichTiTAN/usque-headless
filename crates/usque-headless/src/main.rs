// usque-headless: engine-only WARP MASQUE SOCKS5 for CrimsonX.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};

use usque_core::{
    ConsumerRegistrationClient, DnsMode, EndpointPin, EndpointSelection, FrontendSettings,
    IdentityProvider, IpPolicy, MasqueKeyPair, OperatingMode, Profile, RegistrationOptions,
    TransportPolicy, WarpIdentity,
};
use usque_transport::{MasqueTlsIdentity, Socks5Runtime};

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
    #[arg(long)]
    sni: Option<String>,
    #[arg(long)]
    endpoint: Option<SocketAddr>,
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
    if let Some(sni) = &args.sni {
        profile.endpoint.sni = sni.clone();
    }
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
    let mut runtime = Socks5Runtime::start(&profile, tls_identity).await?;
    println!("socks5 server listening on {}", args.bind);
    println!("tunnel validated");
    tokio::signal::ctrl_c().await?;
    runtime.shutdown().await;
    Ok(())
}
