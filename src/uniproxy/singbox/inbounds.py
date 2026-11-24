from __future__ import annotations

from collections.abc import Sequence
from typing import Literal
from uniproxy.typing import NetworkCIDR, ShadowsocksCipher

from ipaddress import IPv4Address, IPv6Address

from attrs import define, field

from uniproxy.common import ProxyUser, SimpleUser, TuicUser
from uniproxy.utils import maybe_to_str
from uniproxy.versions import VersionInfo, version_info

from .base import BaseInbound, BaseRuleSet
from .http_clients import HttpClient
from .shared import (
    DialFieldsMixin,
    DomainResolver,
    Fallback,
    HttpTransportFieldsMixin,
    InboundMultiplex,
    InboundTLS,
    ListenableMixin,
    ListenFieldsMixin,
    Platform,
    V2RayTransport,
)
from .typing import FallbackAlpn, Network, TunStack

__all__ = (
    "AnyTLSInbound",
    "DirectInbound",
    "HTTPInbound",
    "Inbound",
    "NaiveInbound",
    "ProxyUser",
    "ShadowsocksInbound",
    "SimpleUser",
    "Socks5Inbound",
    "TrojanInbound",
    "TuicInbound",
    "TuicUser",
    "TunInbound",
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
    ListenFieldsMixin,
    HttpTransportFieldsMixin,
    _HttpMixin,
    ListenableMixin,
    BaseInbound,
):
    """
    HTTP proxy listener.

    References:

    1. https://sing-box.sagernet.org/configuration/inbound/socks/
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


@define(slots=False)
class _ShadowsocksMixin:
    method: ShadowsocksCipher
    """
    |Method                       |Key Length|
    |-----------------------------|----------|
    |2022-blake3-aes-128-gcm      |16        |
    |2022-blake3-aes-256-gcm      |32        |
    |2022-blake3-chacha20-poly1305|32        |
    |none                         |/         |
    |aes-128-gcm                  |/         |
    |aes-192-gcm                  |/         |
    |aes-256-gcm                  |/         |
    |chacha20-ietf-poly1305       |/         |
    |xchacha20-ietf-poly1305      |/         |
    """

    password: str | None = None
    """Password for the Shadowsocks server."""

    network: Network | None = None
    """
    Listen network, one of `tcp` `udp`.

    Both if empty.
    """

    users: Sequence[SimpleUser] | None = None
    """Multi-user configuration."""

    # destinations: Sequence[dict] | None = None
    # """Relay configuration."""

    multiplex: InboundMultiplex | None = None
    """
    See [Multiplex](https://sing-box.sagernet.org/configuration/shared/multiplex#inbound) for details.
    """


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
    """

    method: ShadowsocksCipher
    """
    |Method                       |Key Length|
    |-----------------------------|----------|
    |2022-blake3-aes-128-gcm      |16        |
    |2022-blake3-aes-256-gcm      |32        |
    |2022-blake3-chacha20-poly1305|32        |
    |none                         |/         |
    |aes-128-gcm                  |/         |
    |aes-192-gcm                  |/         |
    |aes-256-gcm                  |/         |
    |chacha20-ietf-poly1305       |/         |
    |xchacha20-ietf-poly1305      |/         |
    """

    password: str | None = None
    """Password for the Shadowsocks server."""

    network: Network | None = None
    """
    Listen network, one of `tcp` `udp`.

    Both if empty.
    """

    users: Sequence[SimpleUser] | None = None
    """Multi-user configuration."""

    # destinations: Sequence[dict] | None = None
    # """Relay configuration."""

    multiplex: InboundMultiplex | None = None
    """
    See [Multiplex](https://sing-box.sagernet.org/configuration/shared/multiplex#inbound) for details.
    """


@define
class ShadowsocksInbound(
    ListenFieldsMixin, _ShadowsocksMixin, ListenableMixin, BaseInbound
):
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
    """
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
    """

    users: Sequence[SimpleUser]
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

    transport: BaseTransport | None = None
    """
    V2Ray Transport configuration, see [V2Ray Transport](https://sing-box.sagernet.org/configuration/shared/v2ray-transport/).
    """


@define
class TrojanInbound(ListenFieldsMixin, _TrojanMixin, ListenableMixin, BaseInbound):
    type: Literal["trojan"] = "trojan"


@define(slots=False)
class NaiveMixin:
    """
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
    """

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
    ) = None


@define
class NaiveInbound(ListenFieldsMixin, NaiveMixin, ListenableMixin, BaseInbound):
    type: Literal["naive"] = "naive"


@define(slots=False)
class _TuicMixin:
    """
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
    """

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
class TuicInbound(ListenFieldsMixin, _TuicMixin, ListenableMixin, BaseInbound):
    type: Literal["tuic"] = "tuic"


@define(slots=False)
class _AnyTLSMixin:
    """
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
    """

    users: Sequence[SimpleUser]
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
    type: Literal["anytls"] = "anytls"


@define
class _TunMixin:
    """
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
      "udp_timeout": "5m",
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
    """

    address: Sequence[NetworkCIDR] | None = None
    """IPv4 and IPv6 prefix (CIDR mark) for the tun interface."""

    # inet4_address: str | Sequence[str] | None = None
    # """`inet4_address` is merged to `address` and will be removed in sing-box 1.11.0."""

    # inet6_address: str | Sequence[str] | None = None
    # """`inet6_address` is merged to `address` and will be removed in sing-box 1.11.0."""

    interface_name: str | None = None
    """Virtual device name, automatically selected if empty."""

    mtu: int | None = None
    """The maximum transmission unit."""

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

    endpoint_independent_nat: bool | None = None
    """
    This item is only available on the gvisor stack, other stacks are
    endpoint-independent NAT by default.

    Enable endpoint-independent NAT.

    Performance may degrade slightly, so it is not recommended to enable on
    when it is not needed.
    """

    udp_timeout: float | None = None
    """UDP NAT expiration time in seconds, default is 300 (5 minutes)."""

    # stack: TunStack | None = None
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

    platform: Platform | None = None
    """Platform-specific settings, provided by client applications."""


# FIXME: type error
@define
class TunInbound(ListenFieldsMixin, _TunMixin, BaseInbound):  # type: ignore[misc]
    type: Literal["tun"] = "tun"

    def __attrs_post_init__(self):
        if self.include_interface and self.exclude_interface:
            raise ValueError(
                "Option 'include_interface' and 'exclude_interface' are mutually conflicting."
            )


type Inbound = (
    DirectInbound
    | HTTPInbound
    | Socks5Inbound
    | ShadowsocksInbound
    | TrojanInbound
    | NaiveInbound
    | AnyTLSInbound
    | TuicInbound
    | TunInbound
)
