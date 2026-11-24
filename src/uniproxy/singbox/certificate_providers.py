from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from attrs import define, field

from uniproxy.versions import version_info

from . import options
from .base import BaseCertificateProvider
from .http_clients import HttpClient
from .shared import DNS01Challenge, ExternalAccount


@define()
class AcmeCertificateProvider(BaseCertificateProvider):
    """
    ACME certificate provider.

    Structure:

    ```json
    {
        "type": "acme",
        "tag": "",

        "domain": [],
        "data_directory": "",
        "default_server_name": "",
        "email": "",
        "provider": "",
        "account_key": "",
        "disable_http_challenge": false,
        "disable_tls_alpn_challenge": false,
        "alternative_http_port": 0,
        "alternative_tls_port": 0,
        "external_account": {
            "key_id": "",
            "mac_key": ""
        },
        "dns01_challenge": {},
        "key_type": "",
        "profile": "",
        "http_client": "" // or {}
    }
    ```

    References:

    1. https://sing-box.sagernet.org/configuration/shared/certificate-provider/acme/
    """

    domain: Sequence[str]
    """List of domains."""

    data_directory: str | None = None
    """
    The directory used to store ACME data.

    `$XDG_DATA_HOME/certmagic|$HOME/.local/share/certmagic` is used if empty.
    """

    default_server_name: str | None = None
    """Server name used if the ClientHello ServerName is empty."""

    email: str | None = None
    """Email address for the ACME account."""

    provider: Literal["letsencrypt", "zerossl"] | str | None = None
    """
    The ACME CA provider to use.

    | Value                      | Provider       |
    |----------------------------|----------------|
    | `letsencrypt (default)`    | Let's Encrypt  |
    | `zerossl`                  | ZeroSSL        |
    | `https://...`              | Custom         |

    When `provider` is `zerossl`, sing-box will automatically request ZeroSSL EAB credentials if `email` is set and `external_account` is empty.

    When `provider` is zerossl, at least one of `external_account`, `email`, or `account_key` is required.
    """

    account_key: str | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """PEM-encoded private key of an existing ACME account."""

    disable_http_challenge: bool | None = None
    """Disable HTTP challenges."""

    disable_tls_alpn_challenge: bool | None = None
    """Disable TLS-ALPN challenges."""

    alternative_http_port: int | None = None
    """Alternate port for HTTP challenges."""

    alternative_tls_port: int | None = None
    """Alternate port for TLS-ALPN challenges."""

    external_account: ExternalAccount | None = None
    """External Account Binding credentials."""

    dns01_challenge: DNS01Challenge | None = None
    """DNS-01 challenge configuration."""

    key_type: Literal["ed25519", "p256", "p384", "rsa2048", "rsa4096"] | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """Private key type generated for new certificates."""

    profile: str | None = field(default=None, metadata=version_info(since=(1, 14, 0)))
    """ACME certificate issuance profile."""

    http_client: HttpClient | str | None = field(
        default=None, metadata=version_info(since=(1, 14, 0))
    )
    """HTTP client used for ACME provider requests."""

    type: Literal["acme"] = "acme"
    """Selects `acme` for the `type` field."""


@define(kw_only=True)
class CloudflareOriginCaCertificateProvider(BaseCertificateProvider):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/certificate-provider/cloudflare-origin-ca/
    """

    type: Literal["cloudflare-origin-ca"] = "cloudflare-origin-ca"
    """Selects `cloudflare-origin-ca` for the `type` field."""

    domain: str | list[str] | None = None
    """List of domain names or wildcard domain names to include in the certificate."""

    data_directory: str | None = None
    """Root directory used to store the issued certificate, private key, and metadata."""

    api_token: str | None = None
    """Cloudflare API token used to create the certificate."""

    origin_ca_key: str | None = None
    """Cloudflare Origin CA Key."""

    request_type: Literal["origin-rsa", "origin-ecc"] | None = None
    """The signature type to request from Cloudflare."""

    requested_validity: Literal[0, 7, 30, 90, 365, 730, 1095, 5475] | None = None
    """The requested certificate validity in days."""

    http_client: str | options.HTTPClientReferenceOptions | None = None
    """HTTP Client for all provider HTTP requests."""


@define(kw_only=True)
class TailscaleCertificateProvider(BaseCertificateProvider):
    """
    References:

    1. https://sing-box.sagernet.org/configuration/shared/certificate-provider/tailscale/
    """

    type: Literal["tailscale"] = "tailscale"
    """Selects `tailscale` for the `type` field."""

    endpoint: str | None = None
    """
    The tag of the [Tailscale endpoint](https://sing-box.sagernet.org/configuration/endpoint/tailscale/) to reuse.
    """


type CertificateProvider = (
    AcmeCertificateProvider
    | CloudflareOriginCaCertificateProvider
    | TailscaleCertificateProvider
)
