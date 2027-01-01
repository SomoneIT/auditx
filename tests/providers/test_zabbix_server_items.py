from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from auditx.providers import zabbix_base

SERVER_VALUES = {
    "zabbix[version]": "7.0.5",
    "zabbix[requiredperformance]": "42",
    "zabbix[process,poller,avg,busy]": "85",
    "zabbix[rcache,buffer,pused]": "85",
}


@pytest.mark.parametrize(
    ("server", "proxy"),
    [
        ({"proxy_hostid": "0"}, {"proxy_hostid": "5"}),  # 6.0
        ({"monitored_by": "0", "proxyid": "0"}, {"monitored_by": "1", "proxyid": "5"}),  # 7.0+
        ({"monitored_by": "0", "proxyid": "0"}, {"monitored_by": "2", "proxyid": "0", "proxy_groupid": "3"}),
    ],
)
def test_internal_metrics_are_read_from_the_server_only(
    monkeypatch: pytest.MonkeyPatch, server: dict[str, str], proxy: dict[str, str]
) -> None:
    def get_items(hostids: Any = ("proxy", "server", "template"), **kwargs: Any) -> list[dict[str, Any]]:
        keys = (kwargs.get("filter") or {}).get("key_", [])
        return [
            {"key_": key, "lastvalue": value if hostid == "server" else "1"}
            for hostid in hostids
            for key, value in SERVER_VALUES.items()
            if key in ([keys] if isinstance(keys, str) else keys)
        ]

    client = MagicMock()
    client.host.get.return_value = [
        {"hostid": "proxy", "name": "Proxy", "status": "0", **proxy},
        {"hostid": "server", "name": "Server", "status": "0", **server},
    ]
    client.item.get.side_effect = get_items
    monkeypatch.setattr(zabbix_base, "ZabbixAPI", lambda **kwargs: client)

    facts = zabbix_base._zabbix_base({"api_url": "https://api", "api_token": "tok"})

    assert facts["zabbix.server.version"] == "7.0.5"
    assert facts["zabbix.performance.required_values_per_second"] == 42
    assert facts["zabbix.process.pollers"]["poller"]["busy_percent"] == 85
    assert [cache["used_percent"] for cache in facts["zabbix.cache"].values()] == [85]
