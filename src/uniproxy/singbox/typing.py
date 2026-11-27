from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, Protocol
from uniproxy.typing import AlpnType, ServerAddress

type Network = Literal["tcp", "udp"]
type NetworkProtocol = Literal["tcp", "udp", "icmp"]
type NetworkConn = Literal["wifi", "cellular", "ethernet", "other"]
type LogLevel = Literal[
    "trace", "debug", "info", "warn", "warning", "error", "fatal", "panic"
]

type NatBehavior = Literal[
    "endpoint_independent", "address_dependent", "address_and_port_dependent"
]

type TunStack = Literal["system", "gvisor", "mixed"]
type InboundType = Literal[
    "direct",
    "mixed",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "trojan",
    "naive",
    "hysteria",
    "shadowtls",
    "tuic",
    "hysteria2",
    "vless",
    "tun",
    "redirect",
    "tproxy",
    "anytls",
    "cloudflared",
    "snell",
    "tailcat",
]
type ProtocolOutboundType = Literal[
    "direct",
    "wireguard",
    "anytls",
    "bridge",
    "socks",
    "http",
    "shadowsocks",
    "vmess",
    "trojan",
    "naive",
    "hysteria",
    "shadowtls",
    "vless",
    "tuic",
    "hysteria2",
    "tor",
    "ssh",
    "snell",
    "tailcat",
]
type GroupOutboundType = Literal["selector", "urltest"]
type OutboundType = ProtocolOutboundType | GroupOutboundType

type TLSVersion = Literal["1.0", "1.1", "1.2", "1.3"]

type TcpCongestionControl = Literal["bbr", "cubic", "reno"]
type Hysteria2BbrProfile = Literal["conservative", "standard", "aggressive"]

# Shared
SNIFF_PROTOCOLS = {
    "http",
    "tls",
    "quic",
    "stun",
    "dns",
    "bittorrent",
    "dtls",
    "ssh",
    "rdp",
    "ntp",
}
type SniffProtocol = Literal[
    "http", "tls", "quic", "stun", "dns", "bittorrent", "dtls", "ssh", "rdp", "ntp"
]
type TransportType = Literal["http", "ws", "quic", "grpc", "httpupgrade"]

# Route
type RuleSetType = Literal["inline", "local", "remote"]
# Route
type RuleSetSourceType = Literal["source", "binary"]


class Fallback(Protocol):
    server: ServerAddress
    """Fallback server address."""

    server_port: int
    """Fallback server port."""


type FallbackAlpn = Mapping[AlpnType, Fallback]
