# API参考：使用Nozomi实施OT网络流量分析

## Nozomi Guardian REST API

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/v1/alerts` | GET | 获取安全告警 |
| `/api/v1/assets` | GET | 获取已发现的资产清单 |
| `/api/v1/nodes` | GET | 获取网络节点 |
| `/api/v1/links` | GET | 获取网络链接/连接 |
| `/api/v1/sessions` | GET | 获取活跃网络会话 |
| `/api/v1/queries` | POST | 执行N2OS查询 |
| `/api/v1/health` | GET | 传感器健康状态 |

## 认证

```bash
# Bearer令牌
curl -s -k -H "Authorization: Bearer <token>" https://guardian/api/v1/assets

# API密钥（Vantage）
curl -s -H "X-Api-Key: <key>" https://vantage.nozominetworks.com/api/v1/assets
```

## N2OS查询语言

```sql
-- 查找所有PLC
alerts | where type == plc

-- 查找过去24小时内的新连接
sessions | where first_seen > ago(24h) | sort by bytes desc

-- 查找Modbus流量
sessions | where protocol == modbus | select src_ip, dst_ip, function_code
```

## 支持的OT协议

| 协议 | 检测 | DPI支持 |
|------|------|---------|
| Modbus/TCP | 完整 | 功能码分析 |
| S7comm | 完整 | 块读/写检测 |
| EtherNet/IP (CIP) | 完整 | 服务码检测 |
| DNP3 | 完整 | 对象组解析 |
| OPC UA | 完整 | 服务/节点检测 |
| BACnet | 完整 | 对象/属性分析 |
| PROFINET | 完整 | 周期/非周期检测 |
| IEC 60870-5-104 | 完整 | ASDU类型解析 |

## 告警风险级别

| 级别 | 分数范围 | 响应 |
|------|---------|------|
| 严重 | 9.0 - 10.0 | 立即调查 |
| 高 | 7.0 - 8.9 | 4小时内调查 |
| 中 | 4.0 - 6.9 | 24小时内调查 |
| 低 | 0.1 - 3.9 | 下个班次审查 |

## 传感器部署

| 模式 | 使用场景 |
|------|---------|
| SPAN/镜像 | 交换机镜像端口监控 |
| TAP | 全双工捕获的网络TAP |
| 智能轮询 | 资产信息丰富的主动查询 |

### 参考资料

- Nozomi Guardian API文档: https://www.nozominetworks.com/resources/
- IEC 62443-3-3: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- NIST SP 800-82 Rev 3: https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final
