from __future__ import annotations

from uniproxy.singbox.shared.tls import OutboundTLS
from uniproxy.uniproxy.shared import TLS as UniproxyTLS


# pyrefly: ignore [implicit-any-parameter]
def outbound_tls_from_uniproxy(tls: UniproxyTLS, **kwargs) -> OutboundTLS:
    # TODO: cert or cert path are not handled yet
    return OutboundTLS(
        enabled=tls is not None,
        server_name=tls.server_name,
        insecure=tls.verify is False,
        alpn=tls.alpn,
    )
