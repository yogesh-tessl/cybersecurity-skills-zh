# API参考：Purdue模型OT网络隔离审计

## API端点
0-5级（L0-L5），3.5级DMZ，防火墙规则，资产分类，流量流验证

## 安装
```bash
pip install scapy requests
```

## 库

| 库 | 用途 |
|----|------|
| `scapy` | scapy SDK/客户端 |
| `requests` | requests SDK/客户端 |

## 认证

| 方式 | Header |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
