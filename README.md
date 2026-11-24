# uni-proxy

unchained proxy or universal proxy to eliminate different proxy backend subscription.

## Features

### Version aware checks

`verify` checks version and platform compatibility without mutating the model. It does not validate credentials, connect to a proxy, or replace the upstream parser.

```python
from uniproxy import verify
from uniproxy.singbox import SingBoxConfig
from uniproxy.singbox.endpoints import OpenConnectEndpoint

config = SingBoxConfig(endpoints=[OpenConnectEndpoint(tag="vpn", server="vpn.example")])
diagnostics = verify(config, version=(1, 13, 21))  # incompatible: $.endpoints[0]
verify(config, version=(1, 14, 4), mode="reject")
```

- `warn` returns diagnostics
- `reject` raises `IncompatibleConfig` only for known incompatibilities.

Its `diagnostics` attribute preserves all findings. An explicitly set `False` is checked; an omitted optional field is not. For Surge, also pass `platform="macos"` or `platform="ios"` and the **Surge app version**, not the OS version. Undocumented introduction dates produce `unverified` diagnostics, not errors. A deprecated option is not automatically incompatible.

Pass `version=(major, minor, patch)` or `(major, minor)` (patch defaults to zero). Components must be non-negative integers, not booleans. Release strings such as `"v1.14.4"` are not accepted. `version="head"` checks the pinned development declarations for Mihomo or sing-box, not the latest stable release. Without a numeric release, numeric boundaries are not evaluated. Other releases without an exact snapshot use documented boundaries, not guessed introduction dates.

`platform` accepts `"windows"`, `"linux"`, `"macos"`, `"ios"` or `"android"` (Surge requires `"macos"` or `"ios"`). Choosing a platform is not evidence of support. Missing evidence or an empty diagnostic list does not prove runtime compatibility.

## Similar projects

- [gh:jiang-zhexin/typebox](https://github.com/jiang-zhexin/typebox): Types for the sing-box config. <https://typebox.zhexin.org>
- [surgioproject/surgio](https://github.com/surgioproject/surgio): Generating rules for Surge, Clash, Quantumult like a PRO <https://surgio.js.org>
- [SukkaW/nodelistparser](https://github.com/SukkaW/nodelistparser): Surge / Mihomo (Clash.Meta) nodelist / proxy provider parser and generator
