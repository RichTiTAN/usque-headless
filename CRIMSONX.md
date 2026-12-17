# CrimsonX fork: usque-headless

Fork of [GeorgeXie2333/usque-app](https://github.com/GeorgeXie2333/usque-app) (MIT) adding the headless, engine-only WARP MASQUE engine CrimsonX ships as `Data/usque/usque-headless(.exe)`.

## Changes on top of upstream v0.4.0

- `crates/usque-headless` - a standalone SOCKS5 binary that runs only the MASQUE engine: `--masque <auto|h2|h3>`, `--bind`, `--mtu`, `--family`, `--identity`, `--sni` (default `chatgpt.com`), `--connections` (1-8) and `--bind-ip` to bind every MASQUE socket to a chosen adapter address.
- Per-family socket binding: each MASQUE socket binds to the address of its own family and an unbound family is refused instead of falling back to the default route.

## Build

```bash
cargo build --release -p usque-headless
```

The binary is written to `target/release/usque-headless` (`usque-headless.exe` on Windows).
