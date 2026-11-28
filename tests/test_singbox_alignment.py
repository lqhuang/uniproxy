from __future__ import annotations

from typing import TypeAliasType, get_args

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from attrs import fields
from xattrs import asdict
from xattrs.filters import exclude_if_none

from uniproxy.common import SimpleUser, TuicUser
from uniproxy.singbox import (
    DNS,
    DnsServer,
    Endpoint,
    Inbound,
    Outbound,
    Route,
    Service,
    SingBoxConfig,
    certificate_providers,
    endpoints,
    general,
    options,
)
from uniproxy.singbox.certificate import Certificate
from uniproxy.singbox.dns import HostsDnsServer
from uniproxy.singbox.dns_rules import (
    DnsAction,
    DnsCondition,
    DnsEvaluateAction,
    DnsRespondAction,
)
from uniproxy.singbox.inbounds import MixedInbound, TunInbound
from uniproxy.singbox.outbounds import (
    DirectOutbound,
    LegacyWireGuardOutbound,
    VlessOutbound,
    is_singbox_outbound,
)
from uniproxy.singbox.route import RuleSet
from uniproxy.singbox.route_rules import (
    RouteAction,
    RouteCondition,
    RouteHijackDnsAction,
    RouteOptionsAction,
    RouteSniffAction,
)
from uniproxy.singbox.shared import Fallback, InboundTLS, OutboundTLS
from uniproxy.singbox.shared.headless import HeadlessRule


def wire_names(cls):
    return {f.metadata.get("name", f.name) for f in fields(cls)}


def leaves(alias):
    if isinstance(alias, TypeAliasType):
        yield from leaves(alias.__value__)
    elif get_args(alias):
        for child in get_args(alias):
            yield from leaves(child)
    else:
        yield alias


def branches(node):
    if "oneOf" not in node:
        yield node
    else:
        for variant in node["oneOf"]:
            yield from branches(variant)


def schema_for(track):
    slot = "head" if track == "testing" else "v1.14"
    path = (
        Path(__file__).resolve().parents[1]
        / "upstream-proto/sing-box"
        / slot
        / "proto/schema.json"
    )
    return json.loads(path.read_bytes())


@pytest.mark.parametrize("track", ["stable", "testing"])
def test_registered_variants_and_option_fields(track):
    schema = schema_for(track)
    defs = schema["$defs"]
    assert set(schema["properties"]) == wire_names(SingBoxConfig)
    assert set(schema["properties"]["certificate"]["properties"]) == wire_names(
        Certificate
    )

    for family, alias in {
        "Inbound": Inbound,
        "Outbound": Outbound,
        "Endpoint": Endpoint,
        "Service": Service,
        "DNSServer": DnsServer,
        "CertificateProvider": certificate_providers.CertificateProvider,
        "RuleSet": RuleSet,
        "V2RayTransport": options.V2RayTransport,
        "NetworkNamespace": options.NetworkNamespace,
    }.items():
        models = list(leaves(alias))
        seen = set()
        for variant in branches(defs[family]):
            props = variant["properties"]
            kind = props["type"].get("const", props["type"].get("enum", [None])[0])
            if (family, kind) == ("Outbound", "block"):
                continue  # Replaced by the reject action.
            matches = [
                cls for cls in models if (fields(cls).type.default or "default") == kind
            ]
            for subkey in ("version", "provider"):
                if "const" in props.get(subkey, {}):
                    matches = [
                        cls
                        for cls in matches
                        if getattr(fields(cls), subkey).default
                        == props[subkey]["const"]
                    ]
            assert matches, (family, kind)
            cls = next((cls for cls in matches if set(props) <= wire_names(cls)), None)
            assert cls, (family, kind, set(props) - wire_names(matches[0]))
            seen.add(cls)
            if track == "testing":
                historical = {
                    a.name
                    for a in fields(cls)
                    if {"deprecated", "removed"}.intersection(
                        a.metadata.get("version_info", {})
                    )
                }
                assert wire_names(cls) - set(props) <= historical, (family, kind)
        if track == "testing":
            assert seen == set(models) - {LegacyWireGuardOutbound}

    named = {
        "AnyTLSUser": SimpleUser,
        "ShadowsocksUser": SimpleUser,
        "TrojanUser": SimpleUser,
        "TUICUser": TuicUser,
        "WireGuardPeer": endpoints.Peer,
        "ServerOptions": Fallback,
        "RouteOptions": Route,
        "DNS": DNS,
        "LogOptions": general.Log,
        "NTPOptions": general.NTP,
        "ExperimentalOptions": general.Experimental,
        "CacheFileOptions": general.CacheFile,
    }
    for key, node in defs.items():
        if "properties" not in node:
            continue
        cls = (
            named.get(key)
            or getattr(options, key, None)
            or getattr(endpoints, key.removesuffix("Options"), None)
        )
        assert cls, key
        assert not (set(node["properties"]) - wire_names(cls)), key
    for cls, key in [
        (InboundTLS, "InboundTLSOptions"),
        (OutboundTLS, "OutboundTLSOptions"),
    ]:
        assert set(defs[key]["properties"]) <= wire_names(cls)

    for family, action, alias, condition in [
        ("Rule", "RuleAction", RouteAction, RouteCondition),
        ("DNSRule", "DNSRuleAction", DnsAction, DnsCondition),
    ]:
        conditions = set().union(
            *(v["allOf"][0]["properties"] for v in defs[family]["oneOf"])
        )
        assert conditions <= wire_names(condition)
        by_action = {fields(cls).action.default: cls for cls in leaves(alias)}
        for variant in branches(defs[action]):
            props = variant["properties"]
            kind = props["action"]["const"]
            allowed = conditions | set(props)
            if family == "DNSRule" and kind in ("evaluate", "route-options"):
                allowed.discard("race")  # option description explicitly excludes both
            assert allowed <= wire_names(by_action[kind]), (family, kind)
    assert set().union(
        *(v["properties"] for v in defs["HeadlessRule"]["oneOf"])
    ) <= wire_names(HeadlessRule)


def test_native_config_serializes_conditions_and_nested_options():
    vless = VlessOutbound(
        tag="v",
        server="example.org",
        server_port=443,
        uuid="018dd849-5dc1-7adb-a585-f45398402598",
        transport=options.WsV2RayTransport(path="/v"),
    )
    assert is_singbox_outbound(vless)
    config = SingBoxConfig(
        schema="https://sing-box.sagernet.org/schema.json",
        outbounds=[vless],
        dns=DNS(
            servers=[HostsDnsServer(tag="hosts", predefined={"test.lan": "127.0.0.1"})],
            rules=[
                DnsEvaluateAction(server="hosts", tag="result"),
                DnsRespondAction(match_response="result", ip_is_private=True),
            ],
        ),
        route=Route(
            rules=[
                RouteSniffAction(inbound=["mixed"]),
                RouteOptionsAction(
                    type="logical",
                    mode="or",
                    rules=[RouteCondition(port=443)],
                    override_port=8443,
                ),
                RouteHijackDnsAction(protocol="dns"),
            ]
        ),
    )
    wire = asdict(config, filter=exclude_if_none)
    assert wire["$schema"] == config.schema
    assert wire["outbounds"][0]["transport"] == {"type": "ws", "path": "/v"}
    assert wire["route"]["rules"][1] == {
        "type": "logical",
        "mode": "or",
        "rules": [{"port": 443}],
        "override_port": 8443,
        "action": "route-options",
    }
    assert wire["dns"]["rules"][1] == {
        "action": "respond",
        "match_response": "result",
        "ip_is_private": True,
    }
    assert fields(TunInbound).stack.metadata["version_info"] == {
        "deprecated": (1, 15, 0),
        "removed": (1, 17, 0),
    }
    assert endpoints.MasqueClientEndpoint.__version_info__ == {"since": (1, 15, 0)}
    for cls, keys in [
        (MixedInbound, {"sniff", "domain_strategy"}),
        (DirectOutbound, {"override_address", "override_port"}),
        (DnsCondition, {"action", "outbound", "rule_set_ip_cidr_accept_empty"}),
    ]:
        assert not keys & wire_names(cls)

    with pytest.raises(ValueError, match="match_response"):
        DnsCondition(ip_cidr="10.0.0.0/8")


def test_native_binary_accepts_rendered_config(tmp_path):
    binary = shutil.which("sing-box")
    if not binary or "version 1.14.4\n" not in subprocess.check_output(
        [binary, "version"], text=True
    ):
        pytest.skip("sing-box 1.14.4 not installed")
    config = SingBoxConfig(
        inbounds=[MixedInbound(tag="mix", listen="127.0.0.1", listen_port=19080)],
        outbounds=[
            VlessOutbound(
                tag="v",
                server="192.0.2.1",
                server_port=443,
                uuid="018dd849-5dc1-7adb-a585-f45398402598",
                transport=options.WsV2RayTransport(path="/v"),
            )
        ],
        route=Route(
            rules=[
                RouteSniffAction(inbound="mix"),
                RouteHijackDnsAction(protocol="dns"),
            ]
        ),
        dns=DNS(
            servers=[HostsDnsServer(tag="hosts", predefined={"test.lan": "127.0.0.1"})],
            rules=[
                DnsEvaluateAction(server="hosts", tag="answer"),
                DnsRespondAction(match_response="answer", ip_is_private=True),
            ],
        ),
    )
    path = tmp_path / "config.json"
    path.write_text(json.dumps(asdict(config, filter=exclude_if_none)))
    subprocess.run(["sing-box", "check", "-c", str(path)], check=True)
