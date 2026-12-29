use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};

#[derive(Debug, Clone)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub ip: Ipv4Addr,
    pub netmask: Option<Ipv4Addr>,
    pub prefix_len: Option<u8>,
    pub is_loopback: bool,
    pub is_default_route: bool,
    pub kind_hint: String,
}

impl NetworkInterfaceInfo {
    pub fn is_apipa(&self) -> bool {
        let oct = self.ip.octets();
        oct[0] == 169 && oct[1] == 254
    }

    pub fn cidr_display(&self) -> String {
        if let Some(prefix) = self.prefix_len {
            format!("{}/{}", self.ip, prefix)
        } else {
            self.ip.to_string()
        }
    }

    pub fn subnet_cidr(&self) -> Option<String> {
        let mask = self.netmask?;
        let prefix = self.prefix_len?;
        let net_u32 = u32::from(self.ip) & u32::from(mask);
        let net_ip = Ipv4Addr::from(net_u32);
        Some(format!("{}/{}", net_ip, prefix))
    }

    pub fn display_label(&self) -> String {
        if self.is_default_route {
            format!("{} ({} - {}) [Utama]", self.ip, self.kind_hint, self.name)
        } else {
            format!("{} ({} - {})", self.ip, self.kind_hint, self.name)
        }
    }
}

pub fn is_apipa_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 169 && oct[1] == 254
}

pub fn discover_interfaces() -> Vec<NetworkInterfaceInfo> {
    let primary_route_v4 = local_ip_address::local_ip().ok().and_then(|ip| match ip {
        IpAddr::V4(v4) if !v4.is_loopback() && !is_apipa_ipv4(v4) => Some(v4),
        _ => None,
    });

    let mut results = Vec::new();
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            let is_loopback = iface.is_loopback();
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                let prefix_len = Some(u32::from(v4.netmask).count_ones() as u8);
                let kind_hint = classify_adapter(&iface.name, v4.ip, is_loopback);
                let is_default_route = primary_route_v4 == Some(v4.ip);
                results.push(NetworkInterfaceInfo {
                    name: iface.name,
                    ip: v4.ip,
                    netmask: Some(v4.netmask),
                    prefix_len,
                    is_loopback,
                    is_default_route,
                    kind_hint,
                });
            }
        }
    }

    if results.is_empty() {
        if let Some(ip) = primary_route_v4 {
            results.push(NetworkInterfaceInfo {
                name: "default".to_string(),
                ip,
                netmask: None,
                prefix_len: None,
                is_loopback: ip.is_loopback(),
                is_default_route: true,
                kind_hint: "LAN".to_string(),
            });
        }
    }

    // Prioritize the OS default-route adapter first, then real LAN/Wi-Fi, then virtual/VPN, loopback, APIPA.
    results.sort_by_key(|i| {
        let priority = if i.is_default_route {
            0
        } else if i.is_apipa() || i.kind_hint == "APIPA" {
            4
        } else if i.is_loopback || i.kind_hint == "Loopback" {
            3
        } else if i.kind_hint == "Virtual/VPN" {
            2
        } else {
            1
        };
        (priority, i.ip)
    });
    results
}

pub fn primary_lan_ip(interfaces: &[NetworkInterfaceInfo]) -> String {
    interfaces
        .iter()
        .find(|i| i.is_default_route)
        .or_else(|| {
            interfaces.iter().find(|i| {
                !i.is_loopback && !i.is_apipa() && i.kind_hint != "Virtual/VPN"
            })
        })
        .or_else(|| interfaces.iter().find(|i| !i.is_loopback && !i.is_apipa()))
        .map(|i| i.ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

pub fn classify_adapter(name: &str, ip: Ipv4Addr, is_loopback: bool) -> String {
    if is_loopback || ip.is_loopback() {
        return "Loopback".to_string();
    }
    if is_apipa_ipv4(ip) {
        return "APIPA".to_string();
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("docker")
        || lower.contains("vbox")
        || lower.contains("virtualbox")
        || lower.contains("vmware")
        || lower.contains("vmnet")
        || lower.contains("vethernet")
        || lower.contains("hyper-v")
        || lower.contains("tailscale")
        || lower.contains("wireguard")
        || lower.contains("wg")
        || lower.contains("tun")
        || lower.contains("tap")
        || lower.contains("vpn")
        || lower.contains("wsl")
        || lower.contains("nordlynx")
        || lower.contains("zerotier")
        || lower.contains("hamachi")
        || lower.contains("radmin")
        || lower.contains("bluetooth")
        || lower.contains("local area connection*")
        || lower.contains("npcap")
        || lower.contains("isatap")
        || lower.contains("teredo")
    {
        return "Virtual/VPN".to_string();
    }
    if lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wireless")
        || lower.starts_with("wl")
    {
        return "Wi-Fi".to_string();
    }
    "LAN".to_string()
}

#[derive(Debug, Clone)]
pub struct PortCheckResult {
    pub available: bool,
    pub message: String,
    pub suggested_port: Option<u16>,
}

pub fn check_port_available(bind_ip: &str, port: u16) -> PortCheckResult {
    let ip: IpAddr = bind_ip
        .parse()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let addr = SocketAddr::new(ip, port);
    match TcpListener::bind(addr) {
        Ok(listener) => {
            drop(listener);
            PortCheckResult {
                available: true,
                message: format!("Port {} is available on {}", port, bind_ip),
                suggested_port: None,
            }
        }
        Err(err) => {
            let suggested = find_free_port(ip, port.saturating_add(1));
            PortCheckResult {
                available: false,
                message: format!("Port {} on {} is in use ({})", port, bind_ip, err),
                suggested_port: suggested,
            }
        }
    }
}

pub fn find_free_port(ip: IpAddr, start: u16) -> Option<u16> {
    let begin = start.max(1024);
    for candidate in begin..=begin.saturating_add(200) {
        if TcpListener::bind(SocketAddr::new(ip, candidate)).is_ok() {
            return Some(candidate);
        }
    }
    TcpListener::bind(SocketAddr::new(ip, 0))
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port())
}
