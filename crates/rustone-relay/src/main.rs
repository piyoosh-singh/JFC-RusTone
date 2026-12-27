//! A test of using a JioFiber/AirFiber line away from home: this computer
//! registers to the line like RusTone does, one phone signs in to it over
//! Tailscale with any SIP app, and calls pass between the two.

mod bridge;
mod pj;

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use rustone_core::account::Account;
use rustone_core::jiofiber::{self, Mode};
use rustone_router::CredentialsAnswer;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// The router's address (found by itself when left out).
    #[arg(long)]
    router: Option<String>,
    /// This computer's Tailscale address (found by itself when left out).
    #[arg(long)]
    phone_address: Option<Ipv4Addr>,
    /// The port the phone app connects to.
    #[arg(long, default_value_t = 5070)]
    phone_port: u16,
    /// Write every SIP message to this file. It will hold phone numbers.
    #[arg(long)]
    sip_log: Option<PathBuf>,
}

fn main() -> ExitCode {
    let result = run(&Cli::parse());
    if let Err(e) = &result {
        eprintln!("\nerror: {e:#}");
    }
    if result.is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

fn run(cli: &Cli) -> Result<()> {
    let phone_address = match cli.phone_address {
        Some(address) if address.is_unspecified() => bail!("--phone-address must be one address, not all of them"),
        Some(address) => address,
        None => tailscale_address().context("Tailscale isn't running on this computer; start it and try again")?,
    };

    println!("Looking for the router...");
    let router = match &cli.router {
        Some(router) => router.clone(),
        None => rustone_router::discover().ok_or_else(|| anyhow!("no JioFiber/AirFiber router with a voice line found; try --router 192.168.29.1"))?.0,
    };
    let router_ip = resolve(&router)?;
    println!("Router: {router}. Asking it for this computer's SIP credentials...");
    // Temporary credentials: this is a test, and they need no OTP.
    let credentials = match rustone_router::request_credentials(&router, &rustone_router::hostname(), Mode::Temporary).map_err(anyhow::Error::msg)? {
        CredentialsAnswer::Credentials(credentials) => credentials,
        CredentialsAnswer::Refused(status) => bail!("the router refused SIP credentials ({status})"),
    };
    let mut account = Account::default();
    jiofiber::apply_credentials(&mut account, &credentials, &router);

    let stop = Arc::new(AtomicBool::new(false));
    let handler_stop = stop.clone();
    ctrlc::set_handler(move || handler_stop.store(true, Ordering::Relaxed))?;

    let config = pj::Config {
        account,
        line_address: local_address_towards(router_ip)?,
        router_ip,
        phone_address,
        phone_port: cli.phone_port,
        phone_password: phone_password()?,
        sip_log: cli.sip_log.clone(),
    };
    pj::run(&config, &stop)
}

/// The Tailscale interface's IPv4 address.
fn tailscale_address() -> Option<Ipv4Addr> {
    if_addrs::get_if_addrs().ok()?.into_iter().find_map(|interface| match interface.ip() {
        // The name differs per system; Jio's own network uses the same
        // address range, so the range alone isn't enough.
        IpAddr::V4(ip) if is_tailscale_range(ip) && (interface.name.to_ascii_lowercase().contains("tailscale") || interface.name.starts_with("utun")) => Some(ip),
        _ => None,
    })
}

/// 100.64.0.0/10.
fn is_tailscale_range(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..128).contains(&b)
}

fn resolve(host: &str) -> Result<Ipv4Addr> {
    let addresses = (host, jiofiber::SIP_PORT).to_socket_addrs().with_context(|| format!("cannot find {host}"))?;
    addresses.into_iter().find_map(|a| if let IpAddr::V4(ip) = a.ip() { Some(ip) } else { None }).ok_or_else(|| anyhow!("{host} has no IPv4 address"))
}

/// This computer's address on the router's network (nothing is sent).
fn local_address_towards(router: Ipv4Addr) -> Result<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((router, jiofiber::SIP_PORT))?;
    match socket.local_addr()?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => bail!("no IPv4 address towards the router"),
    }
}

/// A new password each time, without letters that look alike.
fn phone_password() -> Result<String> {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut random = [0u8; 12];
    getrandom::fill(&mut random).map_err(|e| anyhow!("no random numbers: {e}"))?;
    Ok(random.iter().map(|b| char::from(LETTERS[usize::from(b % 32)])).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_addresses() {
        assert!(is_tailscale_range(Ipv4Addr::new(100, 64, 0, 1)) && is_tailscale_range(Ipv4Addr::new(100, 127, 255, 1)));
        assert!(!is_tailscale_range(Ipv4Addr::new(100, 128, 0, 1)) && !is_tailscale_range(Ipv4Addr::new(192, 168, 29, 5)));
    }

    #[test]
    fn passwords_are_long_and_differ() {
        let (a, b) = (phone_password().unwrap(), phone_password().unwrap());
        assert_eq!(a.len(), 12);
        assert_ne!(a, b);
    }
}
