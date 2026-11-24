from __future__ import annotations

from collections.abc import Sequence
from typing import Literal
from uniproxy.typing import AlpnType, ServerAddress

from pathlib import Path

from xattrs import define, field

from uniproxy.utils import maybe_to_str
from uniproxy.versions import version_info

from ..base import AbstractSingBox
from ..certificate_providers import CertificateProvider
from ..typing import TLSVersion


@define
class UTLS(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/tls/#utls
    """

    enabled: bool | None = None
    """Enable uTLS for outbound TLS handshakes."""
    fingerprint: str | None = None
    """ClientHello fingerprint profile for uTLS."""


@define(slots=False)
class BaseDNS01Challenge(AbstractSingBox): ...


@define(slots=False)
class _ChallengeMixin:
    ttl: str | None = None
    """TTL for the temporary TXT record."""

    propagation_delay: str | None = None
    """Delay before propagation checks begin."""

    propagation_timeout: str | None = None
    """Maximum time to wait for DNS record propagation."""

    resolvers: Sequence[str] | None = None
    """Preferred DNS resolvers for propagation checks."""

    override_domain: str | None = None
    """Override the domain used to create the DNS challenge record."""


@define(slots=False)
class _AliMixin:
    access_key_id: str
    """Alibaba Cloud access key ID."""
    access_key_secret: str
    """Alibaba Cloud access key secret."""
    region_id: str
    """Alibaba Cloud DNS region ID."""
    security_token: str
    """The Security Token for STS temporary credentials."""


@define
class AliDNS01Challenge(_ChallengeMixin, _AliMixin, BaseDNS01Challenge):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/dns01_challenge/#alibaba-cloud-dns
    """

    provider: Literal["alidns"] = "alidns"
    """Selects `alidns` for the `provider` field."""


@define(slots=False)
class _CloudflareMixin:
    api_token: str
    """Cloudflare API token with DNS edit permission."""

    zone_token: str
    """Optional API token with `Zone:Read` permission."""


@define
class CloudflareDNS01Challenge(_ChallengeMixin, _CloudflareMixin, BaseDNS01Challenge):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/dns01_challenge/#cloudflare
    """

    provider: Literal["cloudflare"] = "cloudflare"
    """Selects `cloudflare` for the `provider` field."""


@define(slots=False)
class _AcmeDnsMixin:
    username: str
    """ACME-DNS account username."""

    password: str
    """ACME-DNS account password."""

    subdomain: str
    """ACME-DNS subdomain registered for the challenge record."""

    server_url: str
    """Base URL of the ACME-DNS service."""


@define
class AcmeDnsDNS01Challenge(_ChallengeMixin, _AcmeDnsMixin, BaseDNS01Challenge):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/dns01_challenge/#acme-dns
    """

    provider: Literal["acmedns"] = "acmedns"
    """Selects `acmedns` for the `provider` field."""


type DNS01Challenge = (
    AliDNS01Challenge | CloudflareDNS01Challenge | AcmeDnsDNS01Challenge
)


@define
class Fallback(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/inbound/trojan/#fallback
    """

    server: ServerAddress
    """Address of the fallback server."""

    server_port: int
    """Port of the fallback server."""


@define
class ECH(AbstractSingBox):
    enabled: bool | None = None
    pq_signature_schemes_enabled: bool | None = None
    dynamic_record_sizing_disabled: bool | None = None
    key: Sequence[str] | None = None
    key_path: str | None = None


@define
class ExternalAccount(AbstractSingBox):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/certificate-provider/acme/#external_account
    """

    key_id: str | None = None
    """The key identifier."""

    mac_key: str | None = None
    """The MAC key."""


@define(slots=False)
class BaseTLS(AbstractSingBox):
    enabled: bool
    """Enable TLS."""

    insecure: bool | None = None
    """Accepts any server certificate."""

    curve_preferences: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """
    Set of supported key exchange mechanisms. The order of the list is ignored, and key exchange mechanisms are chosen from this list using an internal preference order by Golang.
    """

    handshake_timeout: str | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """TLS handshake timeout, in golang's Duration format."""

    kernel_tx: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Only TLS 1.3 is supported."""

    kernel_rx: bool | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """Only TLS 1.3 is supported."""

    server_name: str | None = None
    """
    Used to verify the hostname on the returned certificates unless insecure is given.

    It is also included in the client's handshake to support virtual hosting unless it is an IP address.
    """

    alpn: Sequence[AlpnType] | None = None
    """
    List of supported application level protocols, in order of preference.

    If both peers support ALPN, the selected protocol will be one from this list,
    and the connection will fail if there is no mutually supported protocol.

    See [Application-Layer Protocol Negotiation](https://en.wikipedia.org/wiki/Application-Layer_Protocol_Negotiation).
    """

    min_version: TLSVersion | None = None
    """
    The minimum TLS version that is acceptable.

    By default, TLS 1.2 is currently used as the minimum when acting as a
    client, and TLS 1.0 when acting as a server.
    """

    max_version: TLSVersion | None = None
    """
    The maximum TLS version that is acceptable.

    By default, the maximum version is currently TLS 1.3.
    """

    cipher_suites: Sequence[str] | None = None
    """
    A list of enabled TLS 1.0–1.2 cipher suites. The order of the list is
    ignored. Note that TLS 1.3 cipher suites are not configurable.

    If empty, a safe default list is used. The default cipher suites might change over time.
    """

    #
    # shared certificate settings
    #

    certificate: Sequence[str] | None = None
    """The server certificate line array, in PEM format."""

    certificate_path: Path | str | None = field(default=None, converter=maybe_to_str)
    """
    > [!NOTE]
    >
    >  Will be automatically reloaded if file modified.

    The path to the server certificate, in PEM format.
    """

    client_certificate: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    Client certificate chain line array, in PEM format.
    """

    client_certificate_path: Path | str | None = field(
        default=None, converter=maybe_to_str, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    The path to client certificate chain, in PEM format.
    """


@define
class InboundTLS(BaseTLS):
    """
    Known as Server TLS in sing-box config.

    References:

    1. https://sing-box.sagernet.org/configuration/shared/tls/#inbound
    """

    key: Sequence[str] | None = None
    """The server private key line array, in PEM format."""

    key_path: Path | str | None = field(default=None, converter=maybe_to_str)
    """
    > [!NOTE]
    >
    >  Will be automatically reloaded if file modified.

    The path to the server certificate, in PEM format.
    """

    certificate_provider: str | CertificateProvider | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """A string or an object."""

    ech: ECH | None = None
    """Encrypted Client Hello settings."""

    # reality: options.InboundRealityOptions | None = None
    # """Reality handshake settings."""

    client_certificate_sha256: str | list[str | list[int]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """List of SHA-256 hashes of client certificates, in base64 format."""

    client_authentication: (
        Literal["no", "request", "require-any", "verify-if-given", "require-and-verify"]
        | None
    ) = field(default=None, metadata=version_info(since=(1, 13, 0)))
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    The type of client authentication to use.

    Available values:

    - `no` (default)
    - `request`
    - `require-any`
    - `verify-if-given`
    - `require-and-verify`

    One of `client_certificate`, `client_certificate_path`, or `client_certificate_public_key_sha256`
    is required if this option is set to `verify-if-given`, or `require-and-verify`.
    """

    client_certificate_public_key_sha256: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    List of SHA-256 hashes of client certificate public keys, in base64 format.
    """

    def __attrs_post_init__(self):
        if self.client_authentication in (
            "verify-if-given",
            "require-and-verify",
        ) and not any([
            self.client_certificate,
            self.client_certificate_path,
            self.client_certificate_public_key_sha256,
        ]):
            raise ValueError(
                "One of `client_certificate`, `client_certificate_path`, "
                "or `client_certificate_public_key_sha256` is required when "
                "`client_authentication` is set to "
                "`verify-if-given` or `require-and-verify`."
            )


@define
class OutboundTLS(BaseTLS):
    """
    Known as Client TLS in sing-box config.

    References:

    1. https://sing-box.sagernet.org/configuration/shared/tls/#outbound
    """

    engine: Literal["go", "apple", "windows"] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """
    > [!NOTE]
    > Since sing-box 1.14.0

    TLS engine to use.

    Values:

    - `go` (default)
    - `apple`
    - `windows`
    """

    disable_sni: bool | None = None
    """Do not send server name in ClientHello."""

    certificate_sha256: str | list[str | list[int]] | None = field(
        default=None, metadata=version_info(since=(1, 15, 0))
    )
    """List of SHA-256 hashes of server certificates, in base64 format."""
    fragment: bool | None = field(default=None, metadata=version_info(since=(1, 12, 0)))

    """Fragment TLS handshakes to bypass firewalls."""
    fragment_fallback_delay: str | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """
    The fallback value used when TLS segmentation cannot automatically determine the wait time.
    """

    record_fragment: bool | None = field(
        default=None, metadata=version_info(since=(1, 12, 0))
    )
    """Fragment TLS handshake into multiple TLS records to bypass firewalls."""

    spoof: str | None = field(default=None, metadata=version_info(since=(1, 14, 0)))
    """
    Inject a forged TLS ClientHello carrying a whitelisted SNI before the real one, to fool SNI-filtering middleboxes that permit specific hostnames.
    """

    spoof_method: str | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """How the forged segment is rejected by the real server."""

    # reality: options.OutboundRealityOptions | None = None
    # """Reality handshake settings."""

    utls: UTLS | None = None
    """uTLS has had repeated fingerprinting vulnerabilities discovered by researchers."""

    certificate_public_key_sha256: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    List of SHA-256 hashes of server certificate public keys, in base64 format.
    """

    client_key: Sequence[str] | None = field(
        default=None, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    Client private key line array, in PEM format.
    """

    client_key_path: Path | str | None = field(
        default=None, converter=maybe_to_str, metadata=version_info(since=(1, 13, 0))
    )
    """
    > [!NOTE]
    >
    > Since sing-box 1.13.0

    The path to client private key, in PEM format.
    """

    ech: ECH | None = None
    """Encrypted Client Hello settings."""
