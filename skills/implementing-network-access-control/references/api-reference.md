# API 参考：实施网络访问控制

## 库

### pyrad（RADIUS 客户端）
- **安装**：`pip install pyrad`
- **文档**：https://pypi.org/project/pyrad/
- `Client(server, secret, dict)` -- 创建 RADIUS 客户端
- `CreateAuthPacket()` -- 构建 Access-Request
- `SendPacket(req)` -- 发送并接收 RADIUS 回复
- 响应代码：`AccessAccept`、`AccessReject`、`AccessChallenge`

### pysnmp（用于交换机查询的 SNMP）
- **安装**：`pip install pysnmp`
- **文档**：https://pysnmp.readthedocs.io/
- `getCmd()` -- SNMP GET 请求
- `nextCmd()` -- SNMP GETNEXT/walk
- `CommunityData()` -- SNMPv2c 社区字符串
- `UsmUserData()` -- SNMPv3 认证

## 802.1X SNMP OID

| OID | 描述 |
|-----|-------------|
| `1.3.6.1.2.1.8802.1.1.1.1.2.1.1.1` | dot1xAuthAuthControlledPortStatus |
| `1.3.6.1.2.1.8802.1.1.1.1.2.1.1.2` | dot1xAuthAuthControlledPortControl |
| `1.3.6.1.2.1.8802.1.1.1.1.2.4.1.1` | dot1xAuthSessionAuthenticMethod |

## RADIUS 属性

| 属性 | 用途 |
|-----------|-----|
| `User-Name` | 客户端身份 |
| `User-Password` | PAP 密码 |
| `NAS-IP-Address` | 交换机/AP IP |
| `NAS-Port-Type` | 端口类型（以太网、无线） |
| `Tunnel-Type` | VLAN 分配（13 = VLAN） |
| `Tunnel-Medium-Type` | 介质（6 = 802） |
| `Tunnel-Private-Group-Id` | 动态分配的 VLAN ID |
| `Filter-Id` | 要应用的 ACL 名称 |

## EAP 方法
- **EAP-TLS**：基于证书（最强，需要 PKI）
- **PEAP**：带 TLS 隧道的密码认证
- **EAP-TTLS**：隧道 TLS（灵活的内部认证）
- **MAB**：MAC 认证旁路（回退，无需认证客户端）

## PacketFence NAC API
- REST API 位于 `https://packetfence:9999/api/v1/`
- `GET /nodes` -- 列出已知设备
- `POST /nodes/{mac}/register` -- 注册设备
- `GET /violations` -- 活跃违规

## 外部参考
- FreeRADIUS: https://freeradius.org/documentation/
- PacketFence NAC: https://www.packetfence.org/doc/
- Cisco ISE: https://developer.cisco.com/docs/identity-services-engine/
- 802.1X RFC 3748: https://datatracker.ietf.org/doc/html/rfc3748
