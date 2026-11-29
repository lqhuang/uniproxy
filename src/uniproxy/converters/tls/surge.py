from __future__ import annotations

from uniproxy.surge.shared import SurgeTLS
from uniproxy.uniproxy.shared import TLS


def surge_tls_from_uniproxy(tls: TLS | None) -> SurgeTLS:
    if tls is None:
        sni = None
    # elif tls.sni is False:
    #     sni = "off"
    else:
        sni = tls.server_name

    return SurgeTLS(
        skip_cert_verify=False if tls is None else tls.verify is False,
        sni=sni,
        # TODO: Implement this
        # server_cert_fingerprint_sha256=tls.server_cert_fingerprint_sha256,
    )
