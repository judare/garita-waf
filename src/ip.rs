//! Con qué se cuenta a un cliente.

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::IpAddr;

/// La red de un cliente: una IPv4 sola; de una IPv6 su /64, que es lo que recibe una casa o una máquina (con la
/// dirección completa bastaría cambiarla en cada intento).
pub fn client_net(ip: IpAddr) -> IpNet {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::from(v4)),
        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new_assert(v6, 64).trunc()),
    }
}

/// `1.2.3.4`, `1.2.3.0/24`, `2800::1` (su /64) o `2800::/32`.
pub fn parse_net(text: &str) -> Option<IpNet> {
    let text = text.trim();
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some(client_net(ip));
    }
    text.parse::<IpNet>().ok().map(|n| n.trunc())
}

/// Como se muestra: sin `/32` en las IP sueltas.
pub fn show(net: &IpNet) -> String {
    match net {
        IpNet::V4(n) if n.prefix_len() == 32 => n.addr().to_string(),
        _ => net.to_string(),
    }
}

/// Una IP sola (o el /64 de un cliente IPv6), no un rango.
pub fn is_single(net: &IpNet) -> bool {
    match net {
        IpNet::V4(n) => n.prefix_len() == 32,
        IpNet::V6(n) => n.prefix_len() >= 64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuenta_por_ipv4_y_por_red_en_ipv6() {
        let net = |s: &str| show(&client_net(s.parse().unwrap()));
        assert_eq!(net("190.1.2.3"), "190.1.2.3");
        assert_eq!(net("::ffff:190.1.2.3"), "190.1.2.3");
        assert_eq!(net("2800:484:1:2:a:b:c:d"), "2800:484:1:2::/64");
    }

    #[test]
    fn lee_ip_y_rangos() {
        assert_eq!(show(&parse_net(" 10.1.2.3/8 ").unwrap()), "10.0.0.0/8");
        assert!(parse_net("hola").is_none());
        assert!(!is_single(&parse_net("10.0.0.0/8").unwrap()));
    }
}
