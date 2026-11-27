from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar, Literal
from uniproxy.typing import NetworkCIDR, ShadowsocksCipher

from ipaddress import IPv4Address, IPv6Address

from attrs import define, field

from uniproxy.utils import maybe_to_str
from uniproxy.versions import VersionInfo, version_info

from .base import AbstractSingBox, BaseInbound, BaseRuleSet
from .http_clients import HttpClientTag, maybe_from_http_client_or_tagstr
from .shared import (
    DialFieldsMixin,
    DomainResolver,
    Fallback,
    Hysteria2Obfs,
    InboundMultiplex,
    InboundTLS,
    ListenableMixin,
    ListenFieldsMixin,
    Platform,
    QuicFieldsMixin,
    UdpNatFieldsMixin,
    V2RayTransport,
)
from .shared.auth import (
    Hysteria2User,
    HysteriaUser,
    ProxyUser,
    SnellUser,
    TailcatUser,
    TuicUser,
    User,
    VlessUser,
    VMessUser,
)
from .typing import FallbackAlpn, NatBehavior, Network, TunStack

__all__ = (
    "AnyTLSInbound",
    "CloudflaredInbound",
    "DirectInbound",
    "HTTPInbound",
    "Hysteria2Inbound",
    "HysteriaInbound",
    "Inbound",
    "MixedInbound",
    "NaiveInbound",
    "ProxyUser",
    "RedirectInbound",
    "ShadowsocksInbound",
    "ShadowtlsInbound",
    "SnellV5Inbound",
    "SnellV6Inbound",
    "Socks5Inbound",
    "TailcatInbound",
    "TproxyInbound",
    "TrojanInbound",
    "TuicInbound",
    "TuicUser",
    "TunInbound",
    "User",
    "VlessInbound",
    "VmessInbound",
)


@define(slots=False)
class _DirectMixin:
    network: Network | None = None
    """
    Listen network, one of `tcp`, `udp`.

    Both if empty.
    """
    override_address: str | IPv4Address | IPv6Address | None = field(
        default=None, converter=maybe_to_str
    )
    """Override the connection destination address."""
    override_port: int | None = None
    """Override the connection destination port."""

    type: Literal["direct"] = "direct"


@define
class DirectInbound(ListenFieldsMixin, _DirectMixin, ListenableMixin, BaseInbound):
    """
    `direct` inbound is a tunnel server.

    ```json
    {
        "type": "direct",
        "tag": "direct-in",

        ... // Listen Fields

        "network": "udp",
        "override_address": "1.0.0.1",
        "override_port": 53
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/direct/
    """


@define(slots=False)
class _HttpMixin:
    users: Sequence[ProxyUser] | None = None
    """HTTP users."""

    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""

    set_system_proxy: bool | None = None
    """Set the system proxy at startup and clear it on shutdown."""

    domain_resolver: str | DomainResolver | None = None
    """DNS server tag or resolver options for resolving domain names."""

    version: Literal[1, 2, 3] | list[Literal[1, 2, 3]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """List of HTTP versions to serve."""


@define
class HTTPInbound(
    ListenFieldsMixin, QuicFieldsMixin, _HttpMixin, ListenableMixin, BaseInbound
):
    """
    HTTP proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/http/
    """

    type: Literal["http"] = "http"


@define(slots=False)
class _Socks5Mixin:
    users: Sequence[ProxyUser] | None = None
    """SOCKS users."""

    domain_resolver: str | DomainResolver | None = None
    """DNS server tag or resolver options for resolving domain names."""


@define
class Socks5Inbound(ListenFieldsMixin, _Socks5Mixin, ListenableMixin, BaseInbound):
    """
    SOCKS4, SOCKS4a, and SOCKS5 proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/socks/
    """

    type: Literal["socks"] = "socks"


@define(kw_only=True)
class ShadowsocksDestination(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/shadowsocks/#relay-structure
    """

    name: str | None = None
    """Name identifying this relay destination."""

    server: str | None = None
    """Address of the server to relay to."""

    server_port: int | None = None
    """Port of the server to relay to."""

    password: str | None = None
    """Shadowsocks credential associated with this relay destination."""


@define(slots=False)
class _ShadowsocksMixin:
    method: ShadowsocksCipher
    """
    | Method                        | Key Length |
    | ----------------------------- | ---------- |
    | 2022-blake3-aes-128-gcm       | 16         |
    | 2022-blake3-aes-256-gcm       | 32         |
    | 2022-blake3-chacha20-poly1305 | 32         |
    | none                          | /          |
    | aes-128-gcm                   | /          |
    | aes-192-gcm                   | /          |
    | aes-256-gcm                   | /          |
    | chacha20-ietf-poly1305        | /          |
    | xchacha20-ietf-poly1305       | /          |
    """

    password: str | None = None
    """Password for the Shadowsocks server."""

    network: Network | None = None
    """
    Listen network, one of `tcp`, `udp`.

    Both if empty.
    """

    users: Sequence[User] | None = None
    """Multi-user configuration."""

    destinations: Sequence[ShadowsocksDestination] | None = None
    """Destination entries for Shadowsocks relay mode."""

    multiplex: InboundMultiplex | None = None
    """
    See [Multiplex](https://sing-box.sagernet.org/configuration/shared/multiplex#inbound) for details.
    """

    managed: bool | None = None
    """Allow the SSM API service to manage users dynamically."""


@define
class ShadowsocksInbound(
    ListenFieldsMixin, _ShadowsocksMixin, ListenableMixin, BaseInbound
):
    """
    Shadowsocks proxy or relay listener.

    Structure

    ```json
    {
      "type": "shadowsocks",
      "tag": "ss-in",

      ... // Listen Fields

      "method": "2022-blake3-aes-128-gcm",
      "password": "8JCsPssfgS8tiRwiMlhARg==",
      "multiplex": {}
    }

    ```

    Multi-User Structure

    ```json
    {
      "method": "2022-blake3-aes-128-gcm",
      "password": "8JCsPssfgS8tiRwiMlhARg==",
      "users": [
        {
          "name": "sekai",
          "password": "PCD2Z4o12bKUoFa3cC97Hw=="
        }
      ],
      "multiplex": {}
    }

    ```

    Relay Structure

    ```json
    {
      "type": "shadowsocks",
      "method": "2022-blake3-aes-128-gcm",
      "password": "8JCsPssfgS8tiRwiMlhARg==",
      "destinations": [
        {
          "name": "test",
          "server": "example.com",
          "server_port": 8080,
          "password": "PCD2Z4o12bKUoFa3cC97Hw=="
        }
      ],
      "multiplex": {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/shadowsocks/
    """

    type: Literal["shadowsocks"] = "shadowsocks"

    def __attrs_post_init__(self):
        if self.users and self.password:
            raise ValueError(
                "ShadowsocksInbound: `users` and `password` are mutually exclusive."
            )
        if not self.users and not self.password:
            raise ValueError(
                "ShadowsocksInbound: either `users` or `password` must be provided."
            )


@define(slots=False)
class _TrojanMixin:
    users: Sequence[User]
    """Trojan users."""

    tls: InboundTLS
    """TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#inbound)."""

    fallback: Fallback | None = None
    """
    There is no evidence that GFW detects and blocks Trojan servers based on HTTP responses, and opening the standard http/s port on the server is a much bigger signature.

    Fallback server configuration. Disabled if `fallback` and `fallback_for_alpn` are empty.
    """

    fallback_for_alpn: FallbackAlpn | None = None
    """
    Fallback server configuration for specified ALPN.

    If not empty, TLS fallback requests with ALPN not in this table will be rejected.
    """

    multiplex: InboundMultiplex | None = None
    """
    See [Multiplex](https://sing-box.sagernet.org/configuration/shared/multiplex#inbound) for details.
    """

    transport: V2RayTransport | None = None
    """
    V2Ray Transport configuration, see [V2Ray Transport](https://sing-box.sagernet.org/configuration/shared/v2ray-transport/).
    """


@define
class TrojanInbound(ListenFieldsMixin, _TrojanMixin, ListenableMixin, BaseInbound):
    """
    Trojan proxy listener.

    Structure:

    ```json
    {
      "type": "trojan",
      "tag": "trojan-in",

      ... // Listen Fields

      "users": [
        {
          "name": "sekai",
          "password": "8JCsPssfgS8tiRwiMlhARg=="
        }
      ],
      "tls": {},
      "fallback": {
        "server": "127.0.0.1",
        "server_port": 8080
      },
      "fallback_for_alpn": {
        "http/1.1": {
          "server": "127.0.0.1",
          "server_port": 8081
        }
      },
      "multiplex": {},
      "transport": {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/trojan/
    """

    type: Literal["trojan"] = "trojan"


@define(slots=False)
class NaiveMixin:
    users: Sequence[ProxyUser]
    """Naive users."""

    tls: InboundTLS
    """TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#inbound)."""

    network: Network | None = None
    """
    Listen network, one of `tcp` `udp`.

    Both if empty.
    """

    quic_congestion_control: (
        Literal["bbr", "bbr_standard", "bbr2", "bbr2_variant", "cubic", "reno"] | None
    ) = field(default=None, metadata=version_info(since=(1, 13, 0)))
    """Congestion control algorithm for QUIC connections."""


@define
class NaiveInbound(ListenFieldsMixin, NaiveMixin, ListenableMixin, BaseInbound):
    """
    NaiveProxy listener.

    Structure:

    ```json
    {
      "type": "naive",
      "tag": "naive-in",
      "network": "udp",
      ...
      // Listen Fields

      "users": [
        {
          "username": "sekai",
          "password": "password"
        }
      ],
      "quic_congestion_control": "",
      "tls": {}
    }
    ```


    References:

    1. https://sing-box.sagernet.org/configuration/inbound/naive/
    """

    type: Literal["naive"] = "naive"
    """Native `type` discriminator (`naive`)."""


@define(slots=False)
class _TuicMixin:
    users: Sequence[TuicUser]
    """TUIC users"""

    tls: InboundTLS
    """TLS configuration"""

    congestion_control: Literal["cubic", "new_reno", "bbr"] | None = None
    """
    QUIC congestion control algorithm One of: `cubic`, `new_reno`, `bbr`.

    `cubic` is used by default.
    """

    auth_timeout: str | None = None
    """
    How long the server should wait for the client to send the authentication command

    `3s` is used by default.
    """

    zero_rtt_handshake: bool | None = None
    """
    Enable 0-RTT QUIC connection handshake on the client side
    This is not impacting much on the performance, as the protocol is fully multiplexed

    > [!WARN]
    >
    > Disabling this is highly recommended, as it is vulnerable to replay attacks.
    > See [Attack of the clones](https://blog.cloudflare.com/even-faster-connection-establishment-with-quic-0-rtt-resumption/#attack-of-the-clones).
    """

    heartbeat: str | None = None
    """
    Interval for sending heartbeat packets for keeping the connection alive

    `10s` is used by default.
    """


@define
class TuicInbound(
    ListenFieldsMixin, QuicFieldsMixin, _TuicMixin, ListenableMixin, BaseInbound
):
    """
    TUIC proxy listener.

    Structure:

    ```json
    {
      "type": "tuic",
      "tag": "tuic-in",

      ... // Listen Fields

      "users": [
        {
          "name": "sekai",
          "uuid": "059032A9-7D40-4A96-9BB1-36823D848068",
          "password": "hello"
        }
      ],
      "congestion_control": "cubic",
      "auth_timeout": "3s",
      "zero_rtt_handshake": false,
      "heartbeat": "10s",
      "tls": {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tuic/
    """

    type: Literal["tuic"] = "tuic"


@define(slots=False)
class _AnyTLSMixin:
    users: Sequence[User]
    """AnyTLS users."""

    tls: InboundTLS
    """TLS configuration, see [TLS](https://sing-box.sagernet.org/configuration/shared/tls/#inbound)."""

    padding_scheme: Sequence[str] | None = None
    """
    AnyTLS padding scheme line array.

    Default padding scheme:

    ```
    [
      "stop=8",
      "0=30-30",
      "1=100-400",
      "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
      "3=9-9,500-1000",
      "4=500-1000",
      "5=500-1000",
      "6=500-1000",
      "7=500-1000"
    ]
    ```
    """


@define
class AnyTLSInbound(ListenFieldsMixin, _AnyTLSMixin, ListenableMixin, BaseInbound):
    """
    AnyTLS proxy listener.

    Structure:

    ```json
    {
      "type": "anytls",
      "tag": "anytls-in",

      ... // Listen Fields

      "users": [
        {
          "name": "sekai",
          "password": "8JCsPssfgS8tiRwiMlhARg=="
        }
      ],
      "padding_scheme": [],
      "tls": {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/anytls/
    """

    type: Literal["anytls"] = "anytls"


@define(slots=False)
class _TunMixin:
    interface_name: str | None = None
    """Virtual device name, automatically selected if empty."""

    netns: str | None = field(default=None, metadata=version_info(since=(1, 14, 0)))
    """Network namespace name, path, or tag for the TUN interface."""

    address: Sequence[NetworkCIDR] | None = None
    """IPv4 and IPv6 prefix (CIDR mark) for the tun interface."""

    mtu: int | None = None
    """The maximum transmission unit."""

    dns_address: str | list[str] | None = None
    """Addresses handled by a `hijack-dns` route rule when configured."""

    dns_mode: Literal["disabled", "native", "hijack"] | None = None
    """How DNS is handled on the TUN interface."""

    auto_route: bool | None = None
    """
    Set the default route to the Tun.

    > [!WARN]
    > To avoid traffic loopback, set `route.auto_detect_interface` or
    > `route.default_interface` or `outbound.bind_interface`

    By default, VPN takes precedence over tun. To make tun go through VPN,
    enable `route.override_android_vpn`.
    """

    iproute2_table_index: int | None = None
    """
    Linux iproute2 table index generated by `auto_route`.

    `2022` is used by default.
    """

    iproute2_rule_index: int | None = None
    """
    Linux iproute2 rule start index generated by `auto_route`.

    `9000` is used by default.
    """

    auto_redirect: bool | None = None
    """
    > ![WARN] Only supported on Linux with `auto_route` enabled.

    Automatically configure iptables/nftables to redirect connections.

    *In Android*：

    Only local connections are forwarded. To share your VPN connection
    over hotspot or repeater, use [VPNHotspot](https://github.com/Mygod/VPNHotspot).

    *In Linux*:

    `auto_route` with `auto_redirect` now works as expected on routers
    **without intervention**.
    """

    auto_redirect_input_mark: str | None = None
    """
    Connection input mark used by `route_address_set` and
    `route_exclude_address_set`.

    `0x2023` is used by default.
    """

    auto_redirect_output_mark: str | None = None
    """
    Connection output mark used by `route_address_set` and
    `route_exclude_address_set`.

    `0x2024` is used by default.
    """

    auto_redirect_iproute2_fallback_rule_index: int | None = field(
        default=None, metadata=version_info(since=(1, 12, 18))
    )
    """Linux iproute2 fallback rule index generated by `auto_redirect`."""

    auto_redirect_nfqueue: int | None = None
    """NFQueue number used by `auto_redirect` pre-matching."""

    auto_redirect_reset_mark: int | str | None = None
    """Connection reset mark used by `auto_redirect` pre-matching."""

    auto_redirect_tproxy_mark: int | str | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Connection TPROXY mark used by the `auto_redirect` iptables backend for IPv6 TCP."""

    exclude_mptcp: bool | None = None
    """Exclude Multipath TCP connections from `auto_redirect`."""

    loopback_address: str | list[str] | None = None
    """Loopback addresses make TCP connections to the specified address connect to the source address."""

    strict_route: bool | None = None
    """
    Enforce strict routing rules when `auto_route` is enabled:

    *In Linux*:

    * Let unsupported network unreachable
    * Make ICMP traffic route to tun instead of upstream interfaces
    * Route all connections to tun

    It prevents IP address leaks and makes DNS hijacking work on Android.

    *In Windows*:

    * Add firewall rules to prevent DNS leak caused by
    Windows' [ordinary multihomed DNS resolution behavior](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd197552%28v%3Dws.10%29)

    It may prevent some applications (such as VirtualBox) from working
    properly in certain situations.
    """

    route_address: Sequence[str] | None = None
    """Use custom routes instead of default when `auto_route` is enabled."""

    route_exclude_address: Sequence[str] | None = None
    """Exclude custom routes when `auto_route` is enabled."""

    route_address_set: Sequence[str | BaseRuleSet] | None = None
    """
    > ![NOTE]
    >
    > Only supported on Linux with nftables and requires `auto_route` and
    > `auto_redirect` enabled.

    Add the destination IP CIDR rules in the specified rule-sets to
    the firewall. Unmatched traffic will bypass the sing-box routes.

    Conflict with `route.default_mark` and `[dialOptions].routing_mark`.
    """

    route_exclude_address_set: Sequence[str | BaseRuleSet] | None = None
    """
    > ![NOTE]
    >
    > Only supported on Linux with nftables and requires `auto_route` and
    > `auto_redirect` enabled.

    Add the destination IP CIDR rules in the specified rule-sets to the
    firewall. Matched traffic will bypass the sing-box routes.

    Conflict with `route.default_mark` and `[dialOptions].routing_mark`.
    """

    stack: TunStack | None = field(
        default=None, metadata=version_info(deprecated=(1, 15, 0), removed=(1, 17, 0))
    )
    """TCP/IP stack."""
    # """
    # TCP/IP stack.
    #
    # | Stack    | Description                                                                                           |
    # |----------|-------------------------------------------------------------------------------------------------------|
    # | `system` | Perform L3 to L4 translation using the system network stack                                           |
    # | `gvisor` | Perform L3 to L4 translation using [gVisor](https://github.com/google/gvisor)'s virtual network stack |
    # | `mixed`  | Mixed `system` TCP stack and `gvisor` UDP stack                                                       |
    #
    # Defaults to the `mixed` stack if the gVisor build tag is enabled, otherwise defaults to the `system` stack.
    #
    # > [!NOTE]
    # >
    # > Deprecated since version 1.15. Removed in version 1.17.
    # """

    multi_queue: bool | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """
    Enable multi-queue support based on `IFF_MULTI_QUEUE`, allowing throughput to scale with the
    number of CPU cores.
    """

    include_interface: Sequence[str] | None = None
    """
    > ![NOTE]
    >
    > Interface rules are only supported on Linux and require `auto_route`.

    Limit interfaces in route. Not limited by default.

    Conflict with `exclude_interface`.
    """

    exclude_interface: Sequence[str] | None = None
    """
    > ![NOTE]
    > When `strict_route` enabled, return traffic to excluded interfaces will
    > not be automatically excluded, so add them as well
    > (example: `br-lan` and `pppoe-wan`).

    Exclude interfaces in route.

    Conflict with `include_interface`.
    """

    include_uid: Sequence[int] | None = None
    """
    > ![NOTE]
    >
    > UID rules are only supported on Linux and require `auto_route`.

    Limit users in route. Not limited by default.
    """

    include_uid_range: Sequence[str] | None = None
    """Limit users in route, but in range."""

    exclude_uid: Sequence[int] | None = None
    """Exclude users in route."""

    exclude_uid_range: Sequence[str] | None = None
    """Exclude users in route, but in range."""

    include_android_user: Sequence[int] | None = None
    """
    > ![NOTE]
    >
    > Android user and package rules are only supported on Android
    > and require `auto_route`.

    Limit android users in route.

    | Common user  | ID |
    |--------------|----|
    | Main         | 0  |
    | Work Profile | 10 |
    """

    include_package: Sequence[str] | None = None
    """Limit android packages in route."""

    exclude_package: Sequence[str] | None = None
    """Exclude android packages in route."""

    exclude_mac_address: str | list[str] | None = None
    """Exclude MAC addresses in route."""

    include_mac_address: str | list[str] | None = None
    """Limit MAC addresses in route. Not limited by default."""

    platform: Platform | None = None
    """Platform-specific settings, provided by client applications."""


@define(kw_only=True)
class TunInbound(UdpNatFieldsMixin, _TunMixin, BaseInbound):
    """
    TUN inbound for routing traffic from a virtual network interface.

    Structure:

    ```json
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "tun0",
      "address": [
        "172.18.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "mtu": 9000,
      "auto_route": true,
      "iproute2_table_index": 2022,
      "iproute2_rule_index": 9000,
      "auto_redirect": false,
      "auto_redirect_input_mark": "0x2023",
      "auto_redirect_output_mark": "0x2024",
      "strict_route": true,
      "route_address": [
        "0.0.0.0/1",
        "128.0.0.0/1",
        "::/1",
        "8000::/1"
      ],
      "route_exclude_address": [
        "192.168.0.0/16",
        "fc00::/7"
      ],
      "route_address_set": [
        "geoip-cloudflare"
      ],
      "route_exclude_address_set": [
        "geoip-cn"
      ],
      "endpoint_independent_nat": false,
      "stack": "system",
      "include_interface": [
        "lan0"
      ],
      "exclude_interface": [
        "lan1"
      ],
      "include_uid": [
        0
      ],
      "include_uid_range": [
        "1000-99999"
      ],
      "exclude_uid": [
        1000
      ],
      "exclude_uid_range": [
        "1000-99999"
      ],
      "include_android_user": [
        0,
        10
      ],
      "include_package": [
        "com.android.chrome"
      ],
      "exclude_package": [
        "com.android.captiveportallogin"
      ],
      "platform": {
        "http_proxy": {
          "enabled": false,
          "server": "127.0.0.1",
          "server_port": 8080,
          "bypass_domain": [],
          "match_domain": []
        }
      },

      // Deprecated
      "gso": false,
      "inet4_address": [
        "172.19.0.1/30"
      ],
      "inet6_address": [
        "fdfe:dcba:9876::1/126"
      ],
      "inet4_route_address": [
        "0.0.0.0/1",
        "128.0.0.0/1"
      ],
      "inet6_route_address": [
        "::/1",
        "8000::/1"
      ],
      "inet4_route_exclude_address": [
        "192.168.0.0/16"
      ],
      "inet6_route_exclude_address": [
        "fc00::/7"
      ],

      ... // Listen Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tun/
    """

    type: Literal["tun"] = "tun"

    def __attrs_post_init__(self) -> None:
        if self.include_interface and self.exclude_interface:
            raise ValueError(
                "Option 'include_interface' and 'exclude_interface' are mutually conflicting."
            )


@define(kw_only=True)
class CloudflaredInbound(BaseInbound):
    """
    Inbound that accepts traffic through a Cloudflare Tunnel.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/cloudflared/
    """

    token: str | None = None
    """
    Base64-encoded tunnel token from the Cloudflare Zero Trust dashboard (`Networks → Tunnels →
    Install connector`).
    """
    ha_connections: int | None = None
    """Number of high-availability connections to the Cloudflare edge."""
    protocol: Literal["auto", "quic", "http2", "h2mux"] | None = None
    """Transport protocol for edge connections."""
    post_quantum: bool | None = None
    """Enable post-quantum key exchange on the control connection."""
    edge_ip_version: Literal[0, 4, 6] | None = None
    """IP version used when connecting to the Cloudflare edge."""
    datagram_version: Literal["v2", "v3"] | None = None
    """Datagram protocol version used for UDP proxying over QUIC."""
    grace_period: str | None = None
    """Graceful shutdown window for in-flight edge connections."""
    region: str | None = None
    """Cloudflare edge region selector."""
    control_dialer: DialFieldsMixin | None = None
    """Dial settings for connections to the Cloudflare control plane."""
    tunnel_dialer: DialFieldsMixin | None = None
    """Dial settings for connections to the Cloudflare edge data plane."""

    type: Literal["cloudflared"] = "cloudflared"


@define(kw_only=True)
class HysteriaInbound(ListenFieldsMixin, BaseInbound):
    """
    Hysteria proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria/
    """

    type: Literal["hysteria"] = "hysteria"
    """Native `type` discriminator (`hysteria`)."""
    recv_window_conn: int | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0))
    )
    """Deprecated receive window; use `stream_receive_window` instead."""
    recv_window_client: int | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0))
    )
    """Deprecated receive window; use `connection_receive_window` instead."""
    max_conn_client: int | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0))
    )
    """Deprecated stream limit; use `max_concurrent_streams` instead."""
    disable_mtu_discovery: bool | None = field(
        default=None, metadata=version_info(deprecated=(1, 14, 0))
    )
    """Deprecated MTU discovery switch; use `disable_path_mtu_discovery` instead."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    up: int | str | None = None
    """Upload bandwidth limit with an explicit unit, such as `100 Mbps`."""
    up_mbps: int | None = None
    """Upload bandwidth limit in megabits per second."""
    down: int | str | None = None
    """Download bandwidth limit with an explicit unit, such as `100 Mbps`."""
    down_mbps: int | None = None
    """Download bandwidth limit in megabits per second."""
    obfs: str | None = None
    """Obfuscated password."""
    users: Sequence[HysteriaUser] | None = None
    """Hysteria users."""
    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""
    idle_timeout: str | None = None
    """Idle connection timeout, in golang's Duration format."""
    keep_alive_period: str | None = None
    """Keep alive period, in golang's Duration format."""
    stream_receive_window: int | str | None = None
    """Stream-level flow-control receive window size."""
    connection_receive_window: int | str | None = None
    """Connection-level flow-control receive window size."""
    max_concurrent_streams: int | None = None
    """Maximum concurrent streams per connection."""
    initial_packet_size: int | None = None
    """Initial QUIC packet size."""
    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""


@define(kw_only=True)
class Hysteria2Inbound(ListenFieldsMixin, BaseInbound):
    """
    Hysteria2 proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/hysteria2/
    """

    type: Literal["hysteria2"] = "hysteria2"
    """Native `type` discriminator (`hysteria2`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    up_mbps: int | None = None
    """Upload bandwidth limit in megabits per second."""
    down_mbps: int | None = None
    """Download bandwidth limit in megabits per second."""
    obfs: Hysteria2Obfs | None = None
    """QUIC traffic obfuscation settings."""
    users: list[Hysteria2User] | None = None
    """Hysteria2 users."""
    ignore_client_bandwidth: bool | None = None
    """Choose congestion control without using the bandwidth advertised by the client."""
    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""
    idle_timeout: str | None = None
    """Idle connection timeout, in golang's Duration format."""
    keep_alive_period: str | None = None
    """Keep alive period, in golang's Duration format."""
    stream_receive_window: int | str | None = None
    """Stream-level flow-control receive window size."""
    connection_receive_window: int | str | None = None
    """Connection-level flow-control receive window size."""
    max_concurrent_streams: int | None = None
    """Maximum concurrent streams per connection."""
    initial_packet_size: int | None = None
    """Initial QUIC packet size."""
    disable_path_mtu_discovery: bool | None = None
    """Disable QUIC path MTU discovery."""
    masquerade: (
        str
        | options.Hysteria2InboundMasqueradeFile
        | options.Hysteria2InboundMasqueradeProxy
        | options.Hysteria2InboundMasqueradeString
        | None
    ) = None
    """HTTP/3 response behavior for unauthenticated requests."""
    bbr_profile: Literal["standard", "conservative", "aggressive"] | None = None
    """BBR congestion control algorithm profile, one of `conservative` `standard` `aggressive`."""
    brutal_debug: bool | None = None
    """Enable debug information logging for Hysteria Brutal CC."""
    realm: Hysteria2InboundRealm | None = None
    """Register this inbound to a Hysteria Realm rendezvous service to enable NAT traversal."""


@define(kw_only=True)
class MixedInbound(ListenFieldsMixin, BaseInbound):
    """
    Combined SOCKS and HTTP proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/mixed/
    """

    type: Literal["mixed"] = "mixed"
    """Native `type` discriminator (`mixed`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    users: Sequence[User] | None = None
    """SOCKS and HTTP users."""
    domain_resolver: str | DomainResolver | None = None
    """DNS server tag or resolver options for resolving domain names."""
    set_system_proxy: bool | None = None
    """Set the system proxy at startup and clear it on shutdown."""
    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""


@define(kw_only=True)
class RedirectInbound(ListenFieldsMixin, BaseInbound):
    """
    Transparent proxy listener for redirected connections.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/redirect/
    """

    type: Literal["redirect"] = "redirect"
    """Native `type` discriminator (`redirect`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""


@define(kw_only=True)
class ShadowtlsInbound(ListenFieldsMixin, BaseInbound):
    """
    ShadowTLS proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/shadowtls/
    """

    type: Literal["shadowtls"] = "shadowtls"
    """Native `type` discriminator (`shadowtls`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    version: Literal[1, 2, 3] | None = None
    """ShadowTLS protocol version."""
    password: str | None = None
    """ShadowTLS password."""
    users: Sequence[ShadowTLSUser] | None = None
    """ShadowTLS users."""
    handshake: ShadowTLSHandshakeOptions | None = None
    """Handshake server settings, including how to dial it."""
    handshake_for_server_name: dict[str, options.ShadowTLSHandshakeOptions] | None = (
        None
    )
    """Handshake server settings keyed by the TLS server name."""
    strict_mode: bool | None = None
    """ShadowTLS strict mode."""
    wildcard_sni: Literal["", "off", "authed", "all"] | None = None
    """ShadowTLS wildcard SNI mode."""


@define(kw_only=True)
class SnellV5Inbound(ListenFieldsMixin, BaseInbound):
    """
    Snell version 5 proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/snell/#structure
    """

    type: Literal["snell"] = "snell"
    """Native `type` discriminator (`snell`)."""
    version: Literal[5] = 5
    """Snell protocol version (`5`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    psk: str | None = None
    """The pre-shared key."""
    users: Sequence[SnellUser] | None = None
    """Snell users."""
    obfs_mode: Literal["none", "http", "tls"] | None = None
    """HTTP obfuscation mode, one of `none` `http`."""


@define(kw_only=True)
class SnellV6Inbound(ListenFieldsMixin, BaseInbound):
    """
    Snell version 6 proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/snell/#version-6-structure
    """

    type: Literal["snell"] = "snell"
    """Native `type` discriminator (`snell`)."""
    version: Literal[6] = 6
    """Snell protocol version (`6`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    psk: str | None = None
    """The pre-shared key."""
    users: list[options.SnellUser] | None = None
    """Snell users."""
    mode: Literal["default", "unshaped", "unsafe-raw"] | None = None
    """Traffic shaping mode, one of `default` `unshaped` `unsafe-raw`."""


@define(kw_only=True)
class TailcatInbound(DialFieldsMixin, BaseInbound):
    """
    Tailcat proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tailcat/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 15, 0)}
    """Library metadata for sing-box version compatibility; not a configuration key."""
    type: Literal["tailcat"] = "tailcat"
    """Native `type` discriminator (`tailcat`)."""
    private_key: str | None = None
    """Private key."""
    pre_shared_key: str | None = None
    """Pre-shared key."""
    users: Sequence[TailcatUser] | None = None
    """Tailcat users."""
    derp_map_url: str | None = None
    """URL of the [DERP map](https://pkg.go.dev/tailscale.com/tailcfg#DERPMap)."""
    derp_region: int | None = None
    """DERP region ID in the DERP map."""
    derp_servers: list[str | options.TailcatInboundDerpServersItemOptions] | None = None
    """Custom DERP servers in [DERPNode](https://pkg.go.dev/tailscale.com/tailcfg#DERPNode) format, with snake_case field names."""
    http_client: HttpClientTag | None = field(
        default=None, converter=maybe_from_http_client_or_tagstr
    )
    """HTTP client used to fetch the DERP map."""


@define(kw_only=True)
class TproxyInbound(ListenFieldsMixin, BaseInbound):
    """
    Transparent proxy listener for Linux TProxy.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/tproxy/
    """

    type: Literal["tproxy"] = "tproxy"
    """Native `type` discriminator (`tproxy`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    network: Literal["tcp", "udp"] | list[Literal["tcp", "udp"]] | None = None
    """Listen network, one of `tcp` `udp`."""
    udp_mapping: NatBehavior | None = None
    """UDP NAT mapping behavior."""
    udp_filtering: NatBehavior | None = None
    """UDP NAT filtering behavior."""
    udp_nat_max: int | None = None
    """Maximum number of UDP NAT sessions."""


@define(kw_only=True)
class VlessInbound(ListenFieldsMixin, BaseInbound):
    """
    VLESS proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/vless/
    """

    type: Literal["vless"] = "vless"
    """Native `type` discriminator (`vless`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    users: Sequence[VlessUser] | None = None
    """VLESS users."""
    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""
    multiplex: InboundMultiplex | None = None
    """Connection multiplexing settings."""
    transport: V2RayTransport | None = None
    """V2Ray transport settings."""


@define(kw_only=True)
class VmessInbound(ListenFieldsMixin, BaseInbound):
    """
    VMess proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/vmess/
    """

    type: Literal["vmess"] = "vmess"
    """Native `type` discriminator (`vmess`)."""
    listen: str | None = None
    """Listen address."""
    listen_port: int | None = None
    """Listen port."""
    users: Sequence[VMessUser] | None = None
    """VMess users."""
    tls: InboundTLS | None = None
    """Server-side TLS settings for incoming connections."""
    multiplex: InboundMultiplex | None = None
    """Connection multiplexing settings."""
    transport: V2RayTransport | None = None
    """V2Ray transport settings."""


type Inbound = (
    CloudflaredInbound
    | HysteriaInbound
    | Hysteria2Inbound
    | MixedInbound
    | RedirectInbound
    | ShadowtlsInbound
    | SnellV5Inbound
    | SnellV6Inbound
    | TailcatInbound
    | TproxyInbound
    | VlessInbound
    | VmessInbound
    | DirectInbound
    | HTTPInbound
    | Socks5Inbound
    | ShadowsocksInbound
    | TrojanInbound
    | NaiveInbound
    | AnyTLSInbound
    | TuicInbound
    | TunInbound
)
