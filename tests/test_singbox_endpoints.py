from __future__ import annotations

import pytest
from xattrs import asdict
from xattrs.filters import exclude_if_none

from uniproxy.singbox.endpoints import (
    OpenConnectEndpoint,
    OpenConnectFormEntry,
    OpenConnectTLS,
    OpenConnectTNCC,
    OpenConnectTNCCCertificate,
    OpenConnectToken,
    OpenVpnClientEndpoint,
    OpenVPNClientTLS,
    OpenVPNPush,
    OpenVPNPushDNSServer,
    OpenVPNRemote,
    OpenvpnServerEndpoint,
    OpenVPNServerTLS,
)


def test_openconnect_endpoint_serializes_documented_fields():
    endpoint = OpenConnectEndpoint(
        tag="openconnect-client",
        server="https://vpn.example.com",
        system=False,
        udp_timeout="1m",
        udp_mapping="address_dependent",
        udp_filtering="address_and_port_dependent",
        udp_nat_max=1024,
        flavor="anyconnect",
        token=OpenConnectToken(mode="totp", secret="secret", counter=1),
        tncc=OpenConnectTNCC(
            certificates=[OpenConnectTNCCCertificate(certificate=["certificate"])]
        ),
        tls=OpenConnectTLS(insecure=False, server_name="vpn.example.com"),
        form_entries=[OpenConnectFormEntry(name="username", value="alice")],
    )

    assert asdict(endpoint, filter=exclude_if_none) == {
        "tag": "openconnect-client",
        "server": "https://vpn.example.com",
        "system": False,
        "udp_timeout": "1m",
        "udp_mapping": "address_dependent",
        "udp_filtering": "address_and_port_dependent",
        "udp_nat_max": 1024,
        "flavor": "anyconnect",
        "token": {"mode": "totp", "secret": "secret", "counter": 1},
        "tncc": {"certificates": [{"certificate": ["certificate"]}]},
        "tls": {"insecure": False, "server_name": "vpn.example.com"},
        "form_entries": [{"name": "username", "value": "alice"}],
        "type": "openconnect",
    }


def test_openconnect_token_rejects_conflicting_secret_sources():
    with pytest.raises(ValueError, match="secret_path"):
        OpenConnectToken(mode="oidc", secret="example", secret_path="token.txt")


def test_openvpn_client_accepts_one_server_or_an_ordered_remote_list():
    tls = OpenVPNClientTLS(certificate_path="ca.pem", version_min="1.2")
    single = OpenVpnClientEndpoint(
        tag="vpn", server="192.0.2.1", server_port=1194, tls=tls
    )
    assert asdict(single, filter=exclude_if_none) == {
        "type": "openvpn-client",
        "tag": "vpn",
        "server": "192.0.2.1",
        "server_port": 1194,
        "tls": {"certificate_path": "ca.pem", "version_min": "1.2"},
    }

    remotes = [
        OpenVPNRemote(server="192.0.2.1", server_port=1194),
        OpenVPNRemote(server="192.0.2.2", server_port=443, network="tcp"),
    ]
    multi = OpenVpnClientEndpoint(tag="vpn", servers=remotes, tls=tls)
    assert asdict(multi, filter=exclude_if_none) == {
        "type": "openvpn-client",
        "tag": "vpn",
        "servers": [
            {"server": "192.0.2.1", "server_port": 1194},
            {"server": "192.0.2.2", "server_port": 443, "network": "tcp"},
        ],
        "tls": {"certificate_path": "ca.pem", "version_min": "1.2"},
    }

    with pytest.raises(ValueError, match="server_port"):
        OpenVpnClientEndpoint(tag="vpn", server="192.0.2.1")
    with pytest.raises(ValueError, match="servers"):
        OpenVpnClientEndpoint(tag="vpn", servers=[])
    with pytest.raises(ValueError, match="servers"):
        OpenVpnClientEndpoint(
            tag="vpn", server="192.0.2.1", server_port=1194, servers=remotes
        )


def test_openvpn_server_serializes_tunnel_users_and_pushed_resolvers():
    server = OpenvpnServerEndpoint(
        tag="office",
        address="10.8.0.1/24",
        listen_port=1194,
        users=[{"username": "alice", "password": "example"}],
        tls=OpenVPNServerTLS(
            certificate_path="server.pem",
            key_path="server.key",
            client_certificate_path="client-ca.pem",
        ),
        push=OpenVPNPush(
            dns_servers=[
                OpenVPNPushDNSServer(
                    addresses=["10.8.0.53"], resolve_domains=["office.test"]
                )
            ]
        ),
    )
    assert asdict(server, filter=exclude_if_none) == {
        "type": "openvpn-server",
        "tag": "office",
        "address": "10.8.0.1/24",
        "listen_port": 1194,
        "users": [{"username": "alice", "password": "example"}],
        "tls": {
            "certificate_path": "server.pem",
            "key_path": "server.key",
            "client_certificate_path": "client-ca.pem",
        },
        "push": {
            "dns_servers": [
                {"addresses": ["10.8.0.53"], "resolve_domains": ["office.test"]}
            ]
        },
    }
