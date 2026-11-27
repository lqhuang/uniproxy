from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import (
    TYPE_CHECKING,
    Any,
    ClassVar,
    Literal,
    NewType,
    TypeGuard,
    assert_never,
    override,
)
from uniproxy.typing import ServerAddress, ShadowsocksCipher

from attrs import define, field

from uniproxy.singbox.http_clients import (
    HttpClientTag,
    maybe_from_http_client_or_tagstr,
)
from uniproxy.uniproxy.typing import VmessCipher
from uniproxy.versions import VersionInfo, version_info

from .base import AbstractSingBox, BaseOutbound
from .shared.common import OutboundMultiplex, UdpOverTcp
from .shared.hysteria import Hysteria2Obfs, Hysteria2Realm
from .shared.mixin import DialableMixin, DialFieldsMixin, QuicFieldsMixin
from .shared.tls import OutboundTLS
from .shared.transport import V2RayTransport
from .typing import Hysteria2BbrProfile, Network

__all__ = (  # noqa: RUF022
    # main
    "OutboundTag",
    "from_outbound_or_tagstr",
    "map_from_outbound_or_tagstr",
    "maybe_from_outbound_or_tagstr",
    # main outbounds
    "AnyTLSOutbound",
    "BridgeOutbound",
    "DirectOutbound",
    "HttpOutbound",
    "Hysteria2Outbound",
    "HysteriaOutbound",
    "NaiveOutbound",
    "SelectorOutbound",
    "ShadowTLSOutbound",
    "ShadowsocksOutbound",
    "SnellOutbound",
    "SocksOutbound",
    "SshOutbound",
    "TailcatOutbound",
    "TorOutbound",
    "TrojanOutbound",
    "TuicOutbound",
    "UrlTestOutbound",
    "VlessOutbound",
    "VmessOutbound",
)

OutboundTag = NewType("OutboundTag", str)


def from_outbound_or_tagstr(x: Outbound | str) -> OutboundTag:
    match x:
        case BaseOutbound() as o:
            return OutboundTag(o.to_tag)
        case str():
            return OutboundTag(x)
        case _:
            assert_never(x)


def maybe_from_outbound_or_tagstr(x: Outbound | str | None) -> OutboundTag | None:
    match x:
        case None:
            return None
        case BaseOutbound() as o:
            return OutboundTag(o.to_tag)
        case str():
            return OutboundTag(x)
        case _:
            assert_never(x)


def map_from_outbound_or_tagstr(xs: Sequence[Outbound | str]) -> Sequence[OutboundTag]:
    return tuple(from_outbound_or_tagstr(i) for i in xs)


@define(slots=False)
class _DirectMixin:
    override_address: ServerAddress | None = None
    """Override the connection destination address."""

    override_port: int | None = None
    """Override the connection destination port."""

    proxy_protocol: Literal[1, 2] | None = None
    """
    Write [Proxy Protocol](https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt)
    in the connection header. Protocol value can be `1` or `2`.
    """


@define
class DirectOutbound(DialFieldsMixin, _DirectMixin, BaseOutbound):
    """
    Outbound that connects directly to the destination.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/direct/
    """

    type: Literal["direct"] = "direct"


@define(slots=False)
class _HttpMixin:
    username: str | None = None
    """Basic authorization username."""

    password: str | None = None
    """Basic authorization password."""

    path: str | None = None
    """Path of HTTP request."""

    headers: Mapping[str, str] | None = None
    """Extra headers of HTTP request."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    disable_version_fallback: bool | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Disable automatic fallback to lower HTTP version."""

    version: Literal[0, 1, 2, 3] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """HTTP version."""


@define
class HttpOutbound(
    QuicFieldsMixin, DialFieldsMixin, _HttpMixin, DialableMixin, BaseOutbound
):
    """
    Outbound that connects through an HTTP CONNECT proxy.

    Examples:

    ```json
    {
      "type": "http",
      "tag": "http-out",

      "server": "127.0.0.1",
      "server_port": 1080,
      "username": "sekai",
      "password": "admin",
      "path": "",
      "headers": {},
      "tls": {},

      ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/http/
    """

    type: Literal["http"] = "http"


@define(slots=False)
class _ShadowsocksMixin:
    method: ShadowsocksCipher
    """Encryption methods."""

    password: str
    """The shadowsocks password."""

    plugin: Literal["obfs-local", "v2ray-plugin"] | str | None = None
    """Shadowsocks SIP003 plugin, implemented in internal."""

    plugin_opts: str | None = None
    """Shadowsocks SIP003 plugin options."""

    network: Network | None = None
    """Enabled network. One of `tcp`, `udp`. Both is enabled by default."""

    udp_over_tcp: Literal[False] | UdpOverTcp | None = None
    """UDP over TCP configuration. Conflict with `multiplex`."""

    multiplex: OutboundMultiplex | None = None
    """See Multiplex for details."""

    def __attrs_post_init__(self):
        if self.udp_over_tcp and self.multiplex:
            raise ValueError(
                "Option 'udp_over_tcp' and 'multiplex' cannot be used together"
            )


@define
class ShadowsocksOutbound(
    DialFieldsMixin, _ShadowsocksMixin, DialableMixin, BaseOutbound
):
    """
    Outbound that connects through a Shadowsocks proxy.

    Examples:

    ```json
    {
        "type": "shadowsocks",
        "tag": "ss-out",

        "server": "127.0.0.1",
        "server_port": 1080,
        "method": "2022-blake3-aes-128-gcm",
        "password": "8JCsPssfgS8tiRwiMlhARg==",
        "plugin": "",
        "plugin_opts": "",
        "network": "udp",
        "udp_over_tcp": false | {},
        "multiplex": {},

        ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/shadowsocks/
    """

    type: Literal["shadowsocks"] = "shadowsocks"


@define(slots=False)
class _VmessMixin:
    uuid: str
    """The VMess user id."""

    security: VmessCipher
    """VMess encryption method."""

    alter_id: int | None = None
    """VMess alter ID. Use `0` for AEAD or `1` for the legacy protocol."""

    global_padding: bool | None = None
    """Add random padding to VMess traffic."""

    authenticated_length: bool | None = True
    """Protocol parameter. Enable length block encryption."""

    network: Network | None = None
    """Enabled network."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    packet_encoding: Literal["packetaddr", "xudp"] | None = None
    """UDP packet encoding."""

    transport: V2RayTransport | None = None
    """V2Ray transport settings."""

    multiplex: OutboundMultiplex | None = None
    """Connection multiplexing settings."""


@define
class VmessOutbound(DialFieldsMixin, _VmessMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a VMess proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/vmess/
    """

    type: Literal["vmess"] = "vmess"


@define(slots=False)
class _TrojanMixin:
    password: str
    """The Trojan password."""

    tls: OutboundTLS | None = None
    """TLS configuration, see [[TLS]]."""

    multiplex: OutboundMultiplex | None = None
    """See [[Multiplex]] for details."""

    transport: V2RayTransport | None = None
    """V2Ray Transport configuration, see V2Ray Transport."""

    network: Network | None = None
    """Enabled network."""


@define
class TrojanOutbound(DialFieldsMixin, _TrojanMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a Trojan proxy.

    Examples:

    ```json
    {
        "type": "trojan",
        "tag": "trojan-out",

        "server": "127.0.0.1",
        "server_port": 1080,
        "password": "8JCsPssfgS8tiRwiMlhARg==",
        "network": "tcp",
        "tls": {},
        "multiplex": {},
        "transport": {},

        ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/trojan/
    """

    type: Literal["trojan"] = "trojan"


@define(slots=False)
class _NaiveMixin:
    tls: OutboundTLS
    """TLS configuration, see [[TLS]]."""

    username: str | None = None
    """Authentication username."""

    password: str | None = None
    """Authentication password."""

    insecure_concurrency: bool | None = None
    """
    Number of concurrent tunnel connections. Multiple connections make the
    tunneling easier to detect through traffic analysis, which defeats the
    purpose of NaiveProxy's design to resist traffic analysis."""

    extra_headers: Mapping[str, str] | None = None
    """Extra headers to send in HTTP requests."""

    udp_over_tcp: Literal[False] | UdpOverTcp | None = None
    """UDP over TCP protocol settings. See [[UDP Over TCP]] for details."""

    quic: bool | None = None
    """Use QUIC instead of HTTP/2."""

    quic_congestion_control: Literal["bbr", "bbr2", "cubic", "reno"] | None = None
    """
    QUIC congestion control algorithm.

    | Algorithm | Description |
    | --------- | ----------- |
    | `bbr`     | BBR         |
    | `bbr2`    | BBRv2       |
    | `cubic`   | CUBIC       |
    | `reno`    | New Reno    |

    `bbr` is used by default (the default of QUICHE, used by Chromium which NaiveProxy is based on).
    """

    quic_session_receive_window: int | str | None = None
    """The initial QUIC session receive window."""

    stream_receive_window: int | str | None = None
    """The flow control window."""


@define
class NaiveOutbound(DialFieldsMixin, _NaiveMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a NaiveProxy server.

    Since sing-box 1.13.0

    Examples:

    ```json
    {
      "type": "naive",
      "tag": "naive-out",

      "server": "127.0.0.1",
      "server_port": 443,
      "username": "sekai",
      "password": "password",
      "insecure_concurrency": 0,
      "extra_headers": {},
      "udp_over_tcp": false | {},
      "quic": false,
      "quic_congestion_control": "",
      "tls": {},

      ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/naive/
    """

    type: Literal["naive"] = "naive"


@define(slots=False)
class _HysteriaMixin:
    server: str
    """The server address."""

    up: int | str
    """Upload bandwidth limit with an explicit unit, such as `100 Mbps`."""

    up_mbps: int
    """Upload bandwidth limit in megabits per second."""

    down: int | str
    """Download bandwidth limit with an explicit unit, such as `100 Mbps`."""

    down_mbps: int
    """Download bandwidth limit in megabits per second."""

    tls: OutboundTLS
    """Client-side TLS settings for the remote connection."""

    server_port: int | None = None
    """The server port."""

    server_ports: Sequence[str] | None = None
    """Server port range list."""

    hop_interval: str | None = None
    """Port hopping interval."""

    obfs: str | None = None
    """Obfuscated password."""

    auth: str | Sequence[int] | None = None
    """Authentication password, in base64."""

    auth_str: str | None = None
    """Authentication password."""

    network: Network | None = None
    """Enabled network."""


@define()
class HysteriaOutbound(DialFieldsMixin, QuicFieldsMixin, _HysteriaMixin, BaseOutbound):
    """
    Outbound that connects through a Hysteria proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria/
    """

    type: Literal["hysteria"] = "hysteria"

    @override
    def __attrs_post_init__(self) -> None:
        super().__attrs_post_init__()
        if self.server_port is None and self.server_ports is None:
            raise ValueError("Either server_port or server_ports must be specified.")
        if self.server_port and self.server_ports:
            raise ValueError(
                "Only one of server_port or server_ports can be specified."
            )


@define(slots=False)
class _AnyTLSMixin:
    password: str
    """The AnyTLS password."""

    tls: OutboundTLS
    """TLS configuration, see [[TLS]]."""

    idle_session_check_interval: str | None = None
    """Interval checking for idle sessions. Default: `30s`."""

    idle_session_timeout: str | None = None
    """In the check, close sessions that have been idle for longer than this. Default: `30s`."""

    min_idle_session: int | None = None
    """In the check, at least the first `n` idle sessions are kept open. Default value: `n=0`."""

    client_metadata: str | None = None
    """Metadata sent by the AnyTLS client."""


@define
class AnyTLSOutbound(DialFieldsMixin, _AnyTLSMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through an AnyTLS proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/anytls/

    Examples:

    ```json
    {
      "type": "anytls",
      "tag": "anytls-out",

      "server": "proxy.example.com",
      "server_port": 443,
      "password": "replace-with-your-password",
      "idle_session_check_interval": "30s",
      "idle_session_timeout": "30s",
      "min_idle_session": 5,
      "tls": {
        "enabled": true,
        "server_name": "proxy.example.com"
      }
    }
    ```
    """

    type: Literal["anytls"] = "anytls"


@define(slots=False)
class _SnellMixin:
    version: Literal[4, 6]
    """Snell protocol version (`6`)."""

    psk: str | None = None
    """The pre-shared key."""
    userkey: str | None = None
    """The user key, used to authenticate against a multi-user server."""
    reuse: bool | None = None
    """Enable connection reuse (the Snell v2 `CONNECT` command)."""
    network: Network | None = None
    """Enabled network."""

    obfs_mode: Literal["none", "http"] | None = None
    """HTTP obfuscation mode, one of `none` `http`."""
    obfs_host: str | None = None
    """The HTTP `Host` header sent when `obfs_mode` is `http`."""

    mode: Literal["default", "unshaped", "unsafe-raw"] | None = None
    """Traffic shaping mode, one of `default` `unshaped` `unsafe-raw`."""

    def __attrs_post_init__(self) -> None:
        from warnings import warn

        if self.version == 4 and self.mode:
            warn("Traffic shaping mode is ignored for Snell version 4.")

        if self.version == 6 and (self.obfs_mode or self.obfs_host):
            warn("HTTP obfuscation is ignored for Snell version 6.")


@define()
class SnellOutbound(DialFieldsMixin, _SnellMixin, DialableMixin, BaseOutbound):
    """
    Snell version 4 / 6 proxy client.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/snell/
    """

    type: Literal["snell"] = "snell"


@define
class SelectorOutbound(BaseOutbound):
    """
    Outbound group that supports manual selection.

    Examples:

    ```json
    {
        "type": "selector",
        "tag": "select",

        "outbounds": [
            "proxy-a",
            "proxy-b",
            "proxy-c"
        ],
        "default": "proxy-c",
        "interrupt_exist_connections": false
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/selector/
    """

    outbounds: Sequence[OutboundTag] = field(converter=map_from_outbound_or_tagstr)
    """List of outbound tags to select."""

    default: Outbound | str | None = None
    """The default outbound tag. The first outbound will be used if empty."""

    interrupt_exist_connections: bool | None = None
    """Interrupt existing connections when the selected outbound has changed."""

    type: Literal["selector"] = "selector"


@define
class UrlTestOutbound(BaseOutbound):
    """
    Outbound group that selects a member by testing a URL.

    Examples:

    ```json
    {
      "type": "urltest",
      "tag": "auto",

      "outbounds": [
        "proxy-a",
        "proxy-b",
        "proxy-c"
      ],
      "url": "",
      "interval": "",
      "tolerance": 0,
      "idle_timeout": "",
      "interrupt_exist_connections": false
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/urltest/
    """

    outbounds: Sequence[OutboundTag] = field(converter=map_from_outbound_or_tagstr)
    """List of outbound tags to test."""

    url: str | None = None
    """The URL to test. `https://www.gstatic.com/generate_204` will be used if empty."""

    interval: str | None = None
    """The test interval. `3m` will be used if empty."""

    tolerance: float | None = None
    """The test tolerance in milliseconds. `50` will be used if empty."""

    idle_timeout: str | None = None
    """The idle timeout. 30m will be used if empty."""

    interrupt_exist_connections: bool | None = None
    """
    Interrupt existing connections when the selected outbound has changed.

    Only outbound connections are affected by this setting, internal connections will always be interrupted.
    """

    type: Literal["urltest"] = "urltest"


@define
class BridgeOutbound(BaseOutbound):
    """
    Outbound that forwards IP traffic directly through a network interface.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/bridge/
    """

    interface: str | None = None
    """Name of the interface through which traffic is forwarded."""

    bridge_name: str | None = None
    """Custom bridge TUN interface name prefix, `bridge` is used by default."""

    iproute2_table_index: int | None = None
    """Linux iproute2 table index."""

    iproute2_rule_index: int | None = None
    """Linux iproute2 rule start index."""

    type: Literal["bridge"] = "bridge"


@define(slots=False)
class _ShadowTLSMixin:
    version: Literal[1, 2, 3] | None = None
    """ShadowTLS protocol version."""

    password: str | None = None
    """Set password."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""


@define()
class ShadowTLSOutbound(DialFieldsMixin, _ShadowTLSMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a ShadowTLS proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/shadowtls/
    """

    type: Literal["shadowtls"] = "shadowtls"


@define(slots=False)
class _Socks5Mixin:
    """The server port."""

    version: Literal["4", "4a", "5"] | None = None
    """The SOCKS version, one of `4` `4a` `5`."""
    username: str | None = None
    """SOCKS username."""
    password: str | None = None
    """SOCKS5 password."""
    network: Network | None = None
    """Enabled network."""
    udp_over_tcp: bool | UdpOverTcp | None = None
    """UDP-over-TCP settings."""


@define()
class SocksOutbound(DialFieldsMixin, _Socks5Mixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a SOCKS proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/socks/
    """

    type: Literal["socks"] = "socks"


@define(slots=False)
class _SshMixin:
    server: str
    """Server address."""
    server_port: int | None = None
    """Server port. 22 will be used if empty."""
    user: str | None = None
    """SSH user, root will be used if empty."""
    password: str | None = None
    """Password."""
    private_key: str | Sequence[str] | None = None
    """Private key."""
    private_key_path: str | None = None
    """Private key path."""
    private_key_passphrase: str | None = None
    """Private key passphrase."""
    host_key: str | Sequence[str] | None = None
    """Host key. Accept any if empty."""
    host_key_algorithms: Sequence[str] | None = None
    """Host key algorithms."""
    client_version: str | None = None
    """Client version. Random version will be used if empty."""
    cipher: str | Sequence[str] | None = None
    """Allowed ciphers. Default values are used if empty."""
    mac: str | Sequence[str] | None = None
    """Allowed MAC algorithms. Default values are used if empty."""
    kex_algorithm: str | Sequence[str] | None = None
    """Allowed key exchange algorithms. Default values are used if empty."""


@define()
class SshOutbound(DialFieldsMixin, _SshMixin, BaseOutbound):
    """
    Outbound that forwards connections through an SSH server.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/ssh/
    """

    type: Literal["ssh"] = "ssh"


@define(kw_only=True)
class TailcatDerpServersItem(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/outbound/tailcat/#derp_servers
    """

    host: str | None = None
    """Host name of the remote DERP server."""
    ipv4: str | None = None
    """IPv4 address of the DERP server."""
    ipv6: str | None = None
    """IPv6 address of the DERP server."""
    derp_port: int | None = None
    """TCP port of the DERP service."""
    stun_port: int | None = None
    """UDP port of the STUN service."""
    cert_name: str | None = None
    """TLS certificate name to verify for the DERP server."""


# TODO: not fully implemented, needs validation and conversion for derp_servers items
@define(slots=False)
class _TailcatMixin:
    server_public_key: str
    """Server public key."""

    server_disco_key: str
    """Server disco public key."""

    private_key: str | None = None
    """
    Private key.

    A random key is used by default.

    Required when the server verifies clients with `users`, or the DERP server
    verifies clients with `verify_client_inbound` or `verify_client_key`.
    """

    pre_shared_key: str | None = None
    """Pre-shared key."""

    derp_map_url: str | None = None
    """URL of the [DERP map](https://pkg.go.dev/tailscale.com/tailcfg#DERPMap)."""

    derp_region: int | None = None
    """DERP region ID in the DERP map."""

    derp_servers: Sequence[str | TailcatDerpServersItem] | None = None
    """Custom DERP servers, see [derp_servers](https://sing-box.sagernet.org/configuration/inbound/tailcat/#derp_servers) in Tailcat inbound."""

    http_client: HttpClientTag | None = field(
        default=None, converter=maybe_from_http_client_or_tagstr
    )
    """HTTP client used to fetch the DERP map."""


@define()
class TailcatOutbound(DialFieldsMixin, _TailcatMixin, BaseOutbound):
    """
    Outbound that connects through a Tailcat proxy.

    Structure:

    ```json
    {
      "type": "tailcat",
      "tag": "tailcat-out",

      "private_key": "",
      "server_public_key": "",
      "server_disco_key": "",
      "pre_shared_key": "",
      "derp_map_url": "",
      "derp_region": 0,
      "derp_servers": [],
      "http_client": {},

      ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/tailcat/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 15, 0)}

    type: Literal["tailcat"] = "tailcat"


@define(slots=False)
class _TorMixin:
    executable_path: str | None = None
    """The path to the Tor executable."""

    extra_args: Sequence[str] | None = None
    """List of extra arguments passed to the Tor instance when started."""

    data_directory: str | None = None
    """The data directory of Tor."""

    torrc: dict[str, str] | None = None
    """Map of torrc options."""


@define()
class TorOutbound(DialFieldsMixin, _TorMixin, BaseOutbound):
    """
    Outbound that forwards connections through Tor.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/tor/
    """

    type: Literal["tor"] = "tor"


@define(slots=False)
class _TuicMixin:
    uuid: str
    """TUIC user uuid."""

    tls: OutboundTLS
    """Client-side TLS settings for the remote connection."""

    password: str | None = None
    """TUIC user password."""

    congestion_control: Literal["cubic", "new_reno", "bbr"] | None = None
    """QUIC congestion control algorithm."""

    udp_relay_mode: Literal["native", "quic"] | None = None
    """UDP packet relay mode."""

    udp_over_stream: bool | None = None
    """Relay UDP over QUIC streams. Conflicts with `udp_relay_mode`."""

    zero_rtt_handshake: bool | None = None
    """Enable the QUIC 0-RTT handshake, which is vulnerable to replay."""

    heartbeat: str | None = None
    """Interval between heartbeat packets that keep the connection alive."""

    network: Network | None = None
    """Enabled network."""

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


@define()
class TuicOutbound(DialFieldsMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a TUIC proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/tuic/
    """

    type: Literal["tuic"] = "tuic"


@define(slots=True)
class _Hysteria2Mixin(QuicFieldsMixin):
    server_ports: Sequence[str] | None = None
    """Server port range list."""

    hop_interval: str | None = None
    """Port hopping interval."""

    hop_interval_max: str | None = None
    """Maximum port hopping interval, used for randomization."""

    up_mbps: int | None = None
    """Upload bandwidth limit in megabits per second."""

    down_mbps: int | None = None
    """Download bandwidth limit in megabits per second."""

    obfs: Hysteria2Obfs | None = None
    """QUIC traffic obfuscation settings."""

    password: str | None = None
    """Authentication password."""

    network: Network | None = None
    """Enabled network."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    bbr_profile: Hysteria2BbrProfile | None = None
    """BBR congestion control algorithm profile, one of `conservative` `standard` `aggressive`."""

    brutal_debug: bool | None = None
    """Enable debug information logging for Hysteria Brutal CC."""

    disable_chrome_parrot: bool | None = None
    """Disable Chrome QUIC fingerprint parroting."""

    realm: Hysteria2Realm | None = None
    """Connect to a Hysteria2 server through a Hysteria Realm rendezvous service."""


@define()
class Hysteria2Outbound(DialFieldsMixin, _Hysteria2Mixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a Hysteria2 proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/hysteria2/
    """

    type: Literal["hysteria2"] = "hysteria2"


@define(slots=False)
class _VlessMixin:
    uuid: str
    """VLESS user id."""

    flow: Literal["xtls-rprx-vision"] | None = None
    """VLESS Sub-protocol."""

    network: Network | None = None
    """Enabled network."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    packet_encoding: Literal["packetaddr", "xudp", ""] | None = None
    """UDP packet encoding, xudp is used by default."""

    multiplex: OutboundMultiplex | None = None
    """Connection multiplexing settings."""

    transport: V2RayTransport | None = None
    """V2Ray transport settings."""


@define()
class VlessOutbound(DialFieldsMixin, _VlessMixin, DialableMixin, BaseOutbound):
    """
    Outbound that connects through a VLESS proxy.

    References:

    1. https://sing-box.sagernet.org/configuration/outbound/vless/
    """

    type: Literal["vless"] = "vless"


type ProtocolOutbound = (
    BridgeOutbound
    | HysteriaOutbound
    | Hysteria2Outbound
    | ShadowTLSOutbound
    | SnellOutbound
    | SocksOutbound
    | SshOutbound
    | TailcatOutbound
    | TorOutbound
    | TuicOutbound
    | VlessOutbound
    | DirectOutbound
    | HttpOutbound
    | ShadowsocksOutbound
    | VmessOutbound
    | TrojanOutbound
    | AnyTLSOutbound
    | NaiveOutbound
)
type GroupOutbound = SelectorOutbound | UrlTestOutbound
type Outbound = ProtocolOutbound | GroupOutbound

_SINGBOX_OUTBOUND_TYPES = {
    BridgeOutbound,
    HysteriaOutbound,
    Hysteria2Outbound,
    ShadowTLSOutbound,
    SnellOutbound,
    SocksOutbound,
    SshOutbound,
    TailcatOutbound,
    TorOutbound,
    TuicOutbound,
    VlessOutbound,
    DirectOutbound,
    HttpOutbound,
    ShadowsocksOutbound,
    VmessOutbound,
    TrojanOutbound,
    AnyTLSOutbound,
    NaiveOutbound,
    SelectorOutbound,
    UrlTestOutbound,
}


def is_singbox_outbound(proxy: Any) -> TypeGuard[Outbound]:
    """
    Check if the instance is valid SingBox Outbound.
    """

    if isinstance(proxy, BaseOutbound):
        try:
            return type(proxy) in _SINGBOX_OUTBOUND_TYPES
        except Exception:  # noqa: BLE001
            return False
    else:
        return False
