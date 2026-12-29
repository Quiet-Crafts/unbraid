# Server import fixtures

All credentials, names and endpoints were invented for these tests. No provider data. Only the server entries are read.

| File | Project example and licence | Changes |
| --- | --- | --- |
| xray.json | XTLS contributors, [Vision client](https://github.com/XTLS/Xray-examples/blob/167cded1a33ac7b0ce76fcf00ea2d8fb0604e927/VLESS-TCP-XTLS-Vision-REALITY/config_client.jsonc), [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) | Adapted the outbound into a panel array, filled the fields, removed comments and local listeners and added a second, synthetic nested VMess config. Fixture under CC BY-SA 4.0. |
| sing-box.json | nekohasekai, [Hysteria2](https://github.com/SagerNet/sing-box/blob/dd41fd809165ededc39f55d8017713cc7a223b30/docs/configuration/outbound/hysteria2.md) and [AnyTLS](https://github.com/SagerNet/sing-box/blob/dd41fd809165ededc39f55d8017713cc7a223b30/docs/configuration/outbound/anytls.md), [GPL-3.0-or-later with name condition](https://github.com/SagerNet/sing-box/blob/dd41fd809165ededc39f55d8017713cc7a223b30/LICENSE) | Combined the example fields with TLS, a selector, a test group and routing. Removed placeholders and unused options. |
| mihomo.yaml | [Trojan](https://github.com/MetaCubeX/Meta-Docs/blob/3554e256b3f64b6eadd1876b3dafdbbaa91b267b/docs/config/proxies/trojan.en.md) and [TUIC](https://github.com/MetaCubeX/Meta-Docs/blob/3554e256b3f64b6eadd1876b3dafdbbaa91b267b/docs/config/proxies/tuic.en.md) | No licence found for Meta-Docs. Original examples using its field names, one block and one flow map. |
| sip008.json | Shadowsocks contributors, [SIP008](https://shadowsocks.org/doc/sip008.html), MIT | Original single-entry example with the documented fields and an obfs-local plugin. |
