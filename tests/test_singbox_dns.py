from __future__ import annotations

from xattrs import asdict
from xattrs.filters import exclude_if_none

from uniproxy.singbox import DNS, SingBoxConfig
from uniproxy.singbox.dns import HostsDnsServer, TcpDnsServer
from uniproxy.singbox.dns_rules import DnsRouteAction


def test_dns_keeps_server_definitions_but_serializes_references_as_tags():
    hosts = HostsDnsServer(tag="bootstrap", predefined={"resolver.test": "192.0.2.53"})
    tcp = TcpDnsServer(tag="upstream", server="resolver.test", domain_resolver=hosts)
    dns = DNS(
        servers=[hosts, tcp],
        final=tcp,
        rules=[DnsRouteAction(domain="resolver.test", server=hosts)],
    )

    assert asdict(SingBoxConfig(dns=dns), filter=exclude_if_none) == {
        "dns": {
            "servers": [
                {
                    "type": "hosts",
                    "tag": "bootstrap",
                    "predefined": {"resolver.test": "192.0.2.53"},
                },
                {
                    "type": "tcp",
                    "tag": "upstream",
                    "server": "resolver.test",
                    "domain_resolver": "bootstrap",
                },
            ],
            "final": "upstream",
            "rules": [
                {"domain": "resolver.test", "action": "route", "server": "bootstrap"}
            ],
        }
    }
