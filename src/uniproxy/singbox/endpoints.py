"""
References:

- https://sing-box.sagernet.org/configuration/endpoint/
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import ClassVar, Literal, override
from uniproxy.typing import IPAddress

from attrs import define, field

from uniproxy.singbox.base import AbstractSingBox
from uniproxy.utils import maybe_to_str
from uniproxy.versions import VersionInfo, version_info

from .base import BaseEndpoint
from .shared.auth import ProxyUser
from .shared.mixin import (
    DialableMixin,
    DialFieldsMixin,
    ListenFieldsMixin,
    QuicFieldsMixin,
    UdpNatBehaviorMixin,
    UdpNatFieldsMixin,
)
from .shared.tls import InboundTLS, OutboundTLS
from .typing import Network, TLSVersion


@define(slots=False)
class _OnDemandMixin:
    on_demand: bool | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """Allow sing-box to disconnect the endpoint when necessary."""


@define(frozen=True)
class Peer:
    """
    Peer record for the WireGuard endpoint.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/wireguard/#peers
    """

    public_key: str
    """
    **Required**

    WireGuard peer public key.
    """

    allowed_ips: Sequence[IPAddress]
    """
    **Required**

    WireGuard allowed IPs.
    """

    pre_shared_key: str | None = None
    """WireGuard pre-shared key."""

    address: str | None = field(default=None, converter=maybe_to_str)
    """
    WireGuard peer address.
    """

    port: int | None = None
    """
    WireGuard peer port.
    """

    persistent_keepalive_interval: int | None = None
    """
    WireGuard persistent keepalive interval, in seconds.

    Disabled by default.
    """

    reserved: str | Sequence[int] | None = None
    """
    WireGuard reserved field bytes.

    Three reserved bytes, as a byte array or a Base64 string.
    """


@define(slots=False)
class _WireguardMixin:
    address: str | Sequence[str]
    """
    **Required**

    List of IP (v4 or v6) address prefixes to be assigned to the interface.
    """

    private_key: str
    """
    **Required**

    WireGuard requires base64-encoded public and private keys.
    These can be generated using the wg(8) utility:

    ```
    wg genkey
    echo "private key" || wg pubkey
    ```
    """

    peers: Sequence[Peer]
    """
    **Required**

    List of WireGuard peers.
    """

    system: bool | None = None
    """
    Use system interface.

    Requires privilege and cannot conflict with exists system interfaces.
    """

    name: str | None = None
    """
    Custom interface name for system interface.
    """

    mtu: int | None = None
    """
    WireGuard MTU.

    `1408` will be used if empty.
    """

    listen_port: int | None = None
    """Local UDP port for WireGuard traffic."""

    workers: int | None = None
    """
    WireGuard worker count. CPU count is used by default.
    """


@define
class WireguardEndpoint(
    DialFieldsMixin, UdpNatFieldsMixin, _OnDemandMixin, _WireguardMixin, BaseEndpoint
):
    """
    WireGuard tunnel endpoint.

    Examples:

    ```json
    {
      "type": "wireguard",
      "tag": "wg-ep",

      "system": false,
      "name": "",
      "mtu": 1408,
      "address": [],
      "private_key": "",
      "listen_port": 10000,
      "peers": [
        {
          "address": "127.0.0.1",
          "port": 10001,
          "public_key": "",
          "pre_shared_key": "",
          "allowed_ips": [],
          "persistent_keepalive_interval": 0,
          "reserved": [0, 0, 0]
        }
      ],
      "workers": 0,

      ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/wireguard/
    """

    type: Literal["wireguard"] = "wireguard"


@define
class TailscaleSSHServer:
    """The object form of `ssh_server` adds restrictions to the tailnet SSH service."""

    enabled: bool | None = None
    disable_pty: bool | None = None
    disable_sftp: bool | None = None
    disable_forwarding: bool | None = None


@define(slots=False)
class _TailscaleMixin:
    state_directory: str | None = None
    """The directory where the Tailscale state is stored."""
    auth_key: str | None = None
    """
    The auth key to create the node. If the node is already created (from state previously stored),
    then this field is not used.
    """
    control_url: str | None = None
    """The coordination server URL."""
    ephemeral: bool | None = None
    """
    Indicates whether the instance should register as an Ephemeral node
    (https://tailscale.com/s/ephemeral-nodes).
    """
    hostname: str | None = None
    """The hostname of the node."""
    accept_routes: bool | None = None
    """Indicates whether the node should accept routes advertised by other nodes."""
    exit_node: str | None = None
    """The exit node name or IP address to use."""
    exit_node_allow_lan_access: bool | None = None
    """Indicates whether locally accessible subnets should be routed directly or via the exit node."""
    advertise_routes: Sequence[str] | None = None
    """CIDR prefixes to advertise into the Tailscale network as reachable through the current node."""
    advertise_exit_node: bool | None = None
    """Indicates whether the node should advertise itself as an exit node."""
    advertise_tags: Sequence[str] | None = None
    """Tags to advertise for this node, for ACL enforcement purposes."""
    listen_port: int | None = None
    """The UDP port to listen on for WireGuard and peer-to-peer traffic."""
    udp_timeout: str | int | None = None
    """UDP NAT expiration. Tailscale also accepts an integer number of seconds."""
    relay_server_port: int | None = None
    """The port to listen on for incoming relay connections from other Tailscale nodes."""
    relay_server_static_endpoints: Sequence[str] | None = None
    """Static endpoints to advertise for the relay server."""
    system_interface: bool | None = None
    """Create a system TUN interface for Tailscale."""
    system_interface_name: str | None = None
    """Custom TUN interface name. By default, `tailscale` (or `utun` on macOS) will be used."""
    system_interface_mtu: int | None = None
    """Override the TUN MTU. By default, Tailscale's own MTU is used."""
    ssh_server: bool | TailscaleSSHServer | None = None
    """Run a Tailscale SSH server on tailnet port 22."""
    taildrop_directory: str | None = None
    """The directory where files received from tailnet peers are stored."""


@define
class TailscaleEndpoint(DialFieldsMixin, _OnDemandMixin, _TailscaleMixin, BaseEndpoint):
    """Join a tailnet. See https://sing-box.sagernet.org/configuration/endpoint/tailscale/."""

    type: Literal["tailscale"] = "tailscale"


@define()
class OpenConnectToken(AbstractSingBox):
    """
    One-time password token configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#token
    """

    mode: Literal["totp", "hotp", "stoken", "oidc"]
    """Token type: `totp`, `hotp`, `stoken`, or `oidc`."""

    secret: str | None = None
    """Software token secret."""

    secret_path: str | None = None
    """Path to the software token secret or OIDC access token."""

    pin: str | None = None
    """RSA SecurID PIN for `stoken` mode."""

    password: str | None = None
    """Password for decrypting a password-protected RSA SecurID token in `stoken` mode."""

    device_id: str | None = None
    """Device ID for decrypting a device-bound RSA SecurID token in `stoken` mode."""

    counter: int | None = None
    """Initial counter for `hotp` mode."""

    def __attrs_post_init__(self) -> None:
        if bool(self.secret) == bool(self.secret_path):
            raise ValueError(
                "Set exactly one of `token.secret` and `token.secret_path`."
            )


@define()
class OpenConnectMobile(AbstractSingBox):
    """
    Mobile device metadata reported to the VPN server.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#mobile
    """

    platform_version: str
    """Mobile operating system version reported to the AnyConnect server."""

    device_type: str
    """Mobile device model or type reported to the AnyConnect server."""

    device_unique_id: str
    """Mobile device identifier reported to the AnyConnect server."""


@define()
class OpenConnectCSD(AbstractSingBox):
    """
    Cisco Secure Desktop configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#csd
    """

    wrapper_path: str | None = None
    """Path to an external AnyConnect CSD wrapper executable."""


@define()
class OpenConnectHIP(AbstractSingBox):
    """
    Host Integrity Protection configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#hip
    """

    wrapper_path: str | None = None
    """Path to an external GlobalProtect HIP report wrapper executable."""


@define()
class OpenConnectTnccCertificate(AbstractSingBox):
    """
    A certificate presented to the TNCC host checker.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#tncccertificates
    """

    certificate: str | Sequence[str] | None = None
    """TNCC machine certificate content in PEM format."""

    certificate_path: str | None = None
    """TNCC machine certificate path in PEM format."""


@define()
class OpenConnectTncc(AbstractSingBox):
    """
    Trusted Network Connect Client configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#tncc
    """

    wrapper_path: str | None = None
    """Path to an external Network Connect TNCC wrapper executable."""
    device_id: str | None = None
    """Device ID reported by the built-in TNCC handler."""
    user_agent: str | None = None
    """User agent used by the built-in TNCC handler."""
    machine_identification_enabled: bool | None = None
    """
    Enable built-in TNCC machine identification, including the platform, hostname, and observed MAC
    addresses.
    """
    certificates: Sequence[OpenConnectTnccCertificate] | None = None
    """Machine certificates used by the built-in TNCC handler to answer certificate requests."""


@define()
class OpenConnectFortinetHostCheck(AbstractSingBox):
    """
    Fortinet host-check configuration.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#fortinet_host_check
    """

    hostcheck: str | None = None
    """Fortinet hostcheck result string."""
    check_virtual_desktop: str | None = None
    """Fortinet virtual desktop check result string."""


@define()
class OpenConnectTLS(AbstractSingBox):
    """
    TLS configuration for the OpenConnect control connection.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#tls
    """

    insecure: bool | None = None
    """Disable verification of the VPN server certificate and hostname."""

    server_name: str | None = None
    """Server name used for TLS SNI and certificate hostname verification."""

    peer_fingerprint: str | Sequence[str] | None = None
    """Allowed server certificate fingerprints. A single string or a list can be specified."""

    system_trust_disabled: bool | None = None
    """Disable the system CA certificate pool."""

    certificate_authority: str | Sequence[str] | None = None
    """Additional trusted CA certificate content in PEM format."""

    certificate_authority_path: str | None = None
    """Path to additional trusted CA certificates in PEM format."""

    client_certificate: str | Sequence[str] | None = None
    """Client certificate chain content in PEM format."""

    client_certificate_path: str | None = None
    """Client certificate chain path in PEM format."""

    client_key: str | Sequence[str] | None = None
    """Client private key content in PEM format."""

    client_key_path: str | None = None
    """Client private key path in PEM format."""

    client_key_password: str | None = None
    """Password for the encrypted client private key."""

    mca_certificate: str | Sequence[str] | None = None
    """AnyConnect multiple-certificate authentication (MCA) certificate chain content in PEM format."""

    mca_certificate_path: str | None = None
    """AnyConnect multiple-certificate authentication (MCA) certificate chain path in PEM format."""

    mca_key: str | Sequence[str] | None = None
    """AnyConnect multiple-certificate authentication (MCA) private key content in PEM format."""

    mca_key_path: str | None = None
    """AnyConnect multiple-certificate authentication (MCA) private key path in PEM format."""

    mca_key_password: str | None = None
    """Password for the encrypted MCA private key."""


@define()
class OpenConnectFormEntry(AbstractSingBox):
    """
    A pre-populated OpenConnect authentication form entry.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/#form_entries
    """

    form_id: str | None = None
    """
    Authentication form identifier used with `form_entries.name` when `form_entries.submission_key`
    is empty.
    """
    submission_key: str | None = None
    """Authentication field submission key."""
    name: str | None = None
    """Authentication field name used with `form_entries.form_id` when `form_entries.submission_key` is empty."""
    value: str | None = None
    """Value supplied automatically for the matching authentication field."""
    promote: bool | None = None
    """Ask for the matching authentication field interactively instead of supplying an automatic value."""


@define(slots=False)
class _OpenConnectMixin:
    server: str
    """OpenConnect HTTPS URL. sing-box adds `https://` if the scheme is omitted."""

    system: bool | None = None
    """Use a system interface instead of gVisor."""

    name: str | None = None
    """Custom name for the system interface."""

    flavor: Literal["anyconnect", "gp", "fortinet", "f5", "pulse", "nc"] | None = None
    """OpenConnect protocol flavor, one of `anyconnect`, `gp`, `fortinet`, `f5`, `pulse`, or `nc`."""
    username: str | None = None
    """Username used to fill matching authentication form fields."""
    password: str | None = None
    """Password used to fill matching authentication form fields."""
    auth_group: str | None = None
    """
    Authentication group used to preselect a matching group, realm, domain, or gateway choice when
    supported by the selected flavor.
    """
    cookie: str | None = None
    """Existing authentication session used to connect without first prompting for credentials."""
    token: OpenConnectToken | None = None
    """Token configuration for automatically answering matching token fields or HTTP Bearer authentication."""
    reported_os: str | None = None
    """Operating system identity reported to the VPN server when supported by the selected flavor."""
    user_agent: str | None = None
    """User agent reported to the VPN server when supported by the selected flavor."""
    version: str | None = None
    """Client version reported separately from `user_agent` when supported by the selected flavor."""
    local_hostname: str | None = None
    """Local hostname reported to the VPN server when supported by the selected flavor."""
    mobile: OpenConnectMobile | None = None
    """AnyConnect mobile client identity. When configured, all three fields are required."""
    csd: OpenConnectCSD | None = None
    """AnyConnect CSD/host scan compliance options."""
    hip: OpenConnectHIP | None = None
    """GlobalProtect HIP check and report options."""
    tncc: OpenConnectTncc | None = None
    """Network Connect TNCC compliance options."""
    fortinet_host_check: OpenConnectFortinetHostCheck | None = None
    """Fortinet hostcheck result override, submitted when requested by the server."""
    no_udp: bool | None = None
    """Disable the DTLS or ESP secondary data channel and use the TLS data channel only."""
    dtls_local_port: int | None = None
    """Local UDP port used by the direct DTLS or ESP secondary data channel."""
    compression_disabled: bool | None = None
    """Disable AnyConnect compression negotiation."""
    compression_mode: Literal["stateless", "all"] | None = None
    """AnyConnect compression mode: `stateless` or `all`."""
    ipv6_disabled: bool | None = None
    """Disable requesting and using IPv6 tunnel configuration."""
    http_keepalive_disabled: bool | None = None
    """Disable HTTP connection reuse during authentication and configuration requests."""
    xml_post_disabled: bool | None = None
    """Disable AnyConnect XML POST authentication and start authentication with the legacy GET flow."""
    external_auth_disabled: bool | None = None
    """
    Disable external browser authentication such as SSO and SAML for AnyConnect, GlobalProtect, and
    Fortinet.
    """
    password_authentication_disabled: bool | None = None
    """
    Abort AnyConnect authentication if the server returns a non-success authentication form,
    matching OpenConnect `--no-passwd` behavior.
    """
    tcp_keep_alive_enabled: bool | None = None
    """Enable TCP keep alive for direct VPN server connections."""
    pfs: bool | None = None
    """Require forward-secret TLS cipher suites for TLS 1.2 and earlier."""
    mtu: int | None = None
    """Preferred tunnel MTU."""
    base_mtu: int | None = None
    """
    Base path MTU used to calculate the AnyConnect, GlobalProtect, F5, and Fortinet tunnel MTU after
    outer IP, transport, and protocol overhead.
    """
    dpd_interval: str | None = None
    """Override the Dead Peer Detection interval."""
    reconnect_timeout: str | None = None
    """Maximum accumulated backoff time after failed reconnect attempts."""
    trojan_interval: str | None = None
    """Override the interval between GlobalProtect HIP reports or Network Connect TNCC checks."""
    queue_length: int | None = None
    """Inbound and outbound packet queue length between the VPN transport and the tunnel interface."""
    allow_insecure_crypto: bool | None = None
    """Enable weak TLS and DTLS cipher suites and TLS 1.0 compatibility required by legacy VPN servers."""
    tls: OpenConnectTLS | None = None
    """TLS settings for the connection."""
    form_entries: Sequence[OpenConnectFormEntry] | None = None
    """Authentication form field overrides."""


@define
class OpenConnectEndpoint(
    DialFieldsMixin, UdpNatFieldsMixin, _OnDemandMixin, _OpenConnectMixin, BaseEndpoint
):
    """
    OpenConnect VPN client. The selected flavor determines which authentication fields apply.

    ```json
    {
        "type": "openconnect",
        "tag": "oc-client",

        "system": false,
        "name": "",

        ... // UDP NAT Fields

        "server": "vpn.example.com",
        "flavor": "anyconnect",
        "username": "",
        "password": "",
        "auth_group": "",
        "cookie": "",
        "token": {
            "mode": "",
            "secret": "",
            "secret_path": "",
            "pin": "",
            "password": "",
            "device_id": "",
            "counter": 0
        },
        "reported_os": "",
        "user_agent": "",
        "version": "",
        "local_hostname": "",
        "mobile": {
            "platform_version": "",
            "device_type": "",
            "device_unique_id": ""
        },
        "csd": {
            "wrapper_path": ""
        },
        "hip": {
            "wrapper_path": ""
        },
        "tncc": {
            "wrapper_path": "",
            "device_id": "",
            "user_agent": "",
            "machine_identification_enabled": false,
            "certificates": [
            {
                "certificate": [],
                "certificate_path": ""
            }
            ]
        },
        "fortinet_host_check": {
            "hostcheck": "",
            "check_virtual_desktop": ""
        },
        "no_udp": false,
        "dtls_local_port": 0,
        "compression_disabled": false,
        "compression_mode": "",
        "ipv6_disabled": false,
        "http_keepalive_disabled": false,
        "xml_post_disabled": false,
        "external_auth_disabled": false,
        "password_authentication_disabled": false,
        "tcp_keep_alive_enabled": false,
        "pfs": false,
        "mtu": 0,
        "base_mtu": 0,
        "dpd_interval": "",
        "reconnect_timeout": "",
        "trojan_interval": "",
        "queue_length": 0,
        "allow_insecure_crypto": false,
        "tls": {
            "insecure": false,
            "server_name": "",
            "peer_fingerprint": [],
            "system_trust_disabled": false,
            "certificate_authority": [],
            "certificate_authority_path": "",
            "client_certificate": [],
            "client_certificate_path": "",
            "client_key": [],
            "client_key_path": "",
            "client_key_password": "",
            "mca_certificate": [],
            "mca_certificate_path": "",
            "mca_key": [],
            "mca_key_path": "",
            "mca_key_password": ""
        },
        "form_entries": [
            {
            "form_id": "",
            "submission_key": "",
            "name": "",
            "value": "",
            "promote": false
            }
        ],
        "on_demand": false,

        ... // Dial Fields
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/openconnect/
    """

    type: Literal["openconnect"] = "openconnect"


@define(slots=False)
class _TunnelServerMixin:
    address: str | Sequence[str]
    """Tunnel prefixes. Supply at most one IPv4 prefix and one IPv6 prefix."""

    listen: str | None = None
    """Local address for incoming connections."""

    listen_port: int | None = None
    """Local port for incoming connections."""

    users: Sequence[ProxyUser] | None = None
    """Username and password pairs for client authentication."""


@define(slots=False)
class _MasqueMixin:
    system: bool | None = None
    """Use a system interface instead of the internal network stack."""

    name: str | None = None
    """Custom name for the system interface."""

    mtu: int | None = None
    """Tunnel MTU. Defaults to 1280."""

    path: str | None = None
    """CONNECT-IP URI template. Defaults to `/.well-known/masque/ip/{target}/{ipproto}/`."""

    advertise_routes: Sequence[str] | None = None
    """IP prefixes to advertise to the peer."""


@define
class MasqueClientEndpoint(
    DialFieldsMixin,
    UdpNatFieldsMixin,
    QuicFieldsMixin,
    _OnDemandMixin,
    _MasqueMixin,
    DialableMixin,
    BaseEndpoint,
):
    """
    MASQUE client endpoint for proxying IP traffic over HTTP CONNECT-IP.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/masque-client/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 15, 0)}

    username: str | None = None
    """Basic authorization username."""

    password: str | None = None
    """Basic authorization password."""

    tls: OutboundTLS | None = None
    """Client-side TLS settings for the remote connection."""

    path: str | None = None
    """URI template path of the IP proxying resource, may contain the `target` and `ipproto` variables."""

    headers: Mapping[str, str | Sequence[str]] | None = None
    """Extra headers of HTTP request."""

    version: Literal[0, 1, 2, 3] | None = None
    """HTTP version. Zero or omission selects HTTP/3."""

    disable_version_fallback: bool | None = None
    """Disable automatic fallback to a lower HTTP version."""

    type: Literal["masque-client"] = "masque-client"


@define
class MasqueServerEndpoint(
    ListenFieldsMixin,
    UdpNatBehaviorMixin,
    QuicFieldsMixin,
    _MasqueMixin,
    _TunnelServerMixin,
    BaseEndpoint,
):
    """
    MASQUE server endpoint for proxying IP traffic over HTTP CONNECT-IP.

    References:

    1. https://sing-box.sagernet.org/configuration/endpoint/masque-server/
    """

    __version_info__: ClassVar[VersionInfo] = {"since": (1, 15, 0)}

    version: Literal[1, 2, 3] | Sequence[Literal[1, 2, 3]] | None = None
    """HTTP versions to serve. Defaults to all three versions."""

    tls: InboundTLS | None = None
    """Server TLS settings. HTTP/3 requires TLS."""

    type: Literal["masque-server"] = "masque-server"


type OpenVPNNetwork = Literal["udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"]


@define
class OpenVpnRemote(DialableMixin, AbstractSingBox):
    """One entry in `openvpn-client.servers`. The network defaults to the client's network."""

    network: OpenVPNNetwork | None = None


@define()
class OpenVpnPullFilter(AbstractSingBox):
    """Match the case-sensitive prefix of an option pushed by the server."""

    action: Literal["accept", "ignore", "reject"]
    text: str


@define(slots=False)
class _OpenVpnControlWrapMixin:
    type: Literal["tls_auth", "tls_crypt", "tls_crypt_v2"]
    key: str | Sequence[str] | None = None
    key_path: str | None = None
    direction: Literal["server", "client"] | None = None
    """Key direction for `tls_auth` only."""


@define
class OpenVpnClientControlWrap(_OpenVpnControlWrapMixin):
    """Wrap client control-channel packets with the inline key or the key at `key_path`."""


@define
class OpenVpnServerControlWrap(_OpenVpnControlWrapMixin):
    force_cookie: bool | None = None
    """Require stateless cookies from UDP `tls_crypt_v2` clients."""


@define(slots=False)
class _OpenVpnTlsMixin:
    certificate: str | Sequence[str] | None = None
    """On a client, the trusted CA. On a server, its own certificate chain."""
    certificate_path: str | None = None
    client_certificate: str | Sequence[str] | None = None
    """On a client, its own certificate chain. On a server, the CA for client certificates."""
    client_certificate_path: str | None = None
    peer_fingerprint: str | Sequence[str] | None = None
    """Allowed SHA-256 fingerprints of the peer's leaf certificate."""
    crl_path: str | None = None
    remote_certificate_ku: str | Sequence[str] | None = None
    remote_certificate_eku: str | None = None
    remote_certificate_tls: Literal["server", "client", "none"] | None = None
    certificate_profile: Literal["legacy", "preferred", "insecure", "suiteb"] | None = (
        None
    )
    ns_certificate_type: Literal["server", "client"] | None = None
    version_min: TLSVersion | None = None
    version_max: TLSVersion | None = None
    cipher: str | None = None
    """Colon-separated TLS cipher suites for TLS 1.2 and earlier."""
    groups: str | None = None
    """Colon-separated TLS key exchange groups."""


@define
class OpenVpnClientTLS(_OpenVpnTlsMixin):
    """OpenVPN client control channel. See https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/#tls."""

    server_name: str | None = None
    server_name_type: Literal["subject", "name", "name-prefix"] | None = None
    client_key: str | Sequence[str] | None = None
    client_key_path: str | None = None
    control_wrap: OpenVpnClientControlWrap | None = None


@define
class OpenVpnServerTLS(_OpenVpnTlsMixin):
    """OpenVPN server control channel. See https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/#tls."""

    key: str | Sequence[str] | None = None
    key_path: str | None = None
    verify_client_certificate: Literal["require", "optional", "none"] | None = None
    client_name: str | None = None
    client_name_type: Literal["subject", "name", "name-prefix"] | None = None
    control_wrap: OpenVpnServerControlWrap | None = None


@define
class OpenVpnPushDnsServer(AbstractSingBox):
    """A pushed resolver group. Clients use the group with the lowest priority number."""

    addresses: Sequence[str]
    """Resolver IP addresses, optionally with ports."""
    priority: int | None = None
    resolve_domains: Sequence[str] | None = None
    dnssec: Literal["yes", "optional", "no"] | None = None
    transport: Literal["plain", "dot", "doh"] | None = None
    sni: str | None = None


@define
class OpenVpnPush(AbstractSingBox):
    """Options sent to OpenVPN clients. See https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/#push."""

    routes: Sequence[str] | None = None
    dns: str | Sequence[str] | None = None
    """Legacy DHCP DNS addresses. Modern `dns_servers` take precedence on compatible clients."""
    dns_servers: Sequence[OpenVpnPushDnsServer] | None = None
    search_domains: Sequence[str] | None = None
    dhcp_options: Sequence[str] | None = None
    redirect_gateway: bool | None = None
    redirect_gateway_flags: Sequence[str] | None = None
    block_outside_dns: bool | None = None
    ping_interval: str | None = None
    ping_restart: str | None = None


@define(slots=False)
class _OpenVpnMixin:
    """Tunnel, data-channel and timing options shared by the OpenVPN client and server."""

    system: bool | None = None
    """Use a system interface."""
    name: str | None = None
    """Custom interface name for the system interface."""
    mtu: int | None = None
    """OpenVPN interface MTU."""
    mode: Literal["tls", "static_key"] | None = None
    """OpenVPN session mode. Defaults to `tls`."""
    peer_address: str | None = None
    """IPv4 tunnel peer address."""
    peer_address_ipv6: str | None = None
    """IPv6 tunnel peer address."""
    topology: Literal["net30", "p2p", "subnet"] | None = None
    static_key: str | Sequence[str] | None = None
    """OpenVPN static key content."""
    static_key_path: str | None = None
    """OpenVPN static key path."""
    key_direction: Literal["server", "client"] | None = None
    """Static key direction, one of `server` or `client`."""
    cipher: str | None = None
    """Data-channel cipher used in `static_key` mode."""
    data_ciphers: Sequence[str] | None = None
    """Allowed OpenVPN data channel ciphers."""
    data_ciphers_fallback: str | None = None
    """Data channel cipher for peers that do not support cipher negotiation."""
    auth: str | None = None
    """OpenVPN data channel authentication digest."""
    mss_fix: int | None = None
    """Maximum OpenVPN UDP packet size used to clamp the MSS of TCP connections sent through the tunnel."""
    mss_fix_disabled: bool | None = None
    """Disable MSS clamping, including the default clamp."""
    mss_fix_mode: Literal["mtu", "fixed"] | None = None
    """OpenVPN MSS calculation mode for an explicit `mss_fix`, one of `mtu` or `fixed`."""
    replay_window: int | None = None
    """UDP data-channel replay window size. `64` is used by default. The maximum is `65536`."""
    replay_window_time: str | None = None
    """UDP data-channel replay window duration. `15s` is used by default and the maximum is `10m`."""
    ping_interval: str | None = None
    """Send a data-channel ping after this interval without sending a packet."""
    ping_restart: str | None = None
    """After this interval without a received packet, a client reconnects and a server closes the session."""
    renegotiate_interval: str | None = None
    """OpenVPN TLS renegotiation interval."""
    renegotiate_disabled: bool | None = None
    """Disable time-based TLS renegotiation, including the default interval."""
    renegotiate_bytes: int | None = None
    """Renegotiate data-channel keys after this many bytes."""
    renegotiate_packets: int | None = None
    """Renegotiate data-channel keys after this many packets."""
    handshake_window: str | None = None
    """Time limit for the initial TLS handshake and each renegotiation."""


@define
class OpenVpnClientEndpoint(
    DialFieldsMixin, UdpNatBehaviorMixin, _OnDemandMixin, _OpenVpnMixin, BaseEndpoint
):
    """OpenVPN client. See https://sing-box.sagernet.org/configuration/endpoint/openvpn-client/."""

    server: str | None = None
    """Single server address. Use either `server` with `server_port`, or `servers`."""
    server_port: int | None = None
    """Port of the single server."""
    servers: Sequence[OpenVpnRemote] | None = None
    """Alternative servers to try in order."""
    network: OpenVPNNetwork | None = None
    """Default transport for remotes without a network override. Defaults to `udp`."""
    udp_timeout: str | int | None = None
    """UDP NAT expiration. OpenVPN also accepts an integer number of seconds."""
    remote_random: bool | None = None
    """Randomize the `servers` order before connecting."""
    address: str | Sequence[str] | None = None
    """Local tunnel prefixes. Required in `static_key` mode, optional in TLS mode."""
    username: str | None = None
    password: str | None = None
    auth_retry: Literal["none", "nointeract", "interact"] | None = None
    """Behavior after username/password authentication fails."""
    static_challenge: str | None = None
    """Static challenge text shown when requesting an authentication response."""
    static_challenge_echo: bool | None = None
    """Show the static challenge response as plain text."""
    tls: OpenVpnClientTLS | None = None
    """OpenVPN TLS client settings for the control channel."""
    fragment: int | None = None
    """Maximum OpenVPN UDP packet size for data-channel fragmentation."""
    compression: (
        Literal["none", "no", "lz4", "lz4-v2", "stub", "stub-v2", "disabled", "off"]
        | None
    ) = None
    """
    OpenVPN `compress` framing mode, one of `none`, `no`, `lz4`, `lz4-v2`, `stub`, `stub-v2`,
    `disabled`, or `off`.
    """
    compression_lzo: (
        Literal["none", "no", "yes", "adaptive", "asym", "disabled", "off"] | None
    ) = None
    """OpenVPN `comp-lzo` mode, one of `none`, `no`, `yes`, `adaptive`, `asym`, `disabled`, or `off`."""
    allow_compression: Literal["no", "asym", "yes"] | None = None
    """Policy for compression pushed by the server, one of `no`, `asym`, or `yes`."""
    route_no_pull: bool | None = None
    """
    Ignore routes, DNS and DHCP settings, route metrics, `redirect-gateway`, `redirect-private`,
    `block-ipv6`, and `block-outside-dns` pushed by the server.
    """
    pull_filters: Sequence[OpenVpnPullFilter] | None = None
    """Ordered filters for options pushed by the server."""
    routes: Sequence[str] | None = None
    """IPv4 and IPv6 prefixes preferred by sing-box routing for this OpenVPN endpoint."""
    route_gateway: str | None = None
    """IPv4 gateway for routes through the OpenVPN endpoint."""
    route_metric: int | None = None
    """Default metric for routes through the OpenVPN endpoint."""
    redirect_gateway: bool | None = None
    """Prefer the OpenVPN endpoint for all IPv4 destinations in sing-box routing."""
    redirect_gateway_flags: Sequence[str] | None = None
    """OpenVPN `redirect-gateway` flags."""
    redirect_private: bool | None = None
    """Accept `redirect_gateway_flags` without adding a default-route preference."""
    block_ipv6: bool | None = None
    """Reject IPv6 traffic locally instead of sending it through the VPN."""
    ping_restart_disabled: bool | None = None
    """Disable the initial `120s` UDP pull timeout and any locally configured ping restart timeout."""
    tls_timeout: str | None = None
    """Initial retransmission timeout for TLS control packets. The OpenVPN default `2s` is used when empty."""
    explicit_exit_notify: int | None = None
    """Number of OpenVPN exit notifications sent when closing a UDP connection."""

    type: Literal["openvpn-client"] = "openvpn-client"

    @override
    def __attrs_post_init__(self) -> None:
        super().__attrs_post_init__()
        if bool(self.server) == bool(self.servers):
            raise ValueError(
                "Set either `server` or a nonempty `servers` list, not both."
            )
        if self.server and not self.server_port:
            raise ValueError("Set `server_port` when using `server`.")


@define
class OpenVpnServerEndpoint(
    ListenFieldsMixin, _OpenVpnMixin, _TunnelServerMixin, BaseEndpoint
):
    """OpenVPN server. See https://sing-box.sagernet.org/configuration/endpoint/openvpn-server/."""

    network: Network | None = None
    """OpenVPN transport network, one of `udp` or `tcp`."""
    remote: str | None = None
    """Fixed remote peer address for a UDP `static_key` server."""
    remote_port: int | None = None
    """Fixed remote peer port for a UDP `static_key` server."""
    max_clients: int | None = None
    """Maximum number of established and pending TLS client sessions."""
    duplicate_cn: bool | None = None
    """Allow multiple active clients with the same authenticated certificate common name or username."""
    tls: OpenVpnServerTLS | None = None
    """OpenVPN TLS server settings for the control channel."""
    push: OpenVpnPush | None = None
    """Options pushed to clients."""

    type: Literal["openvpn-server"] = "openvpn-server"


type Endpoint = (
    WireguardEndpoint
    | TailscaleEndpoint
    | OpenConnectEndpoint
    | OpenVpnClientEndpoint
    | OpenVpnServerEndpoint
    | MasqueClientEndpoint
    | MasqueServerEndpoint
)
