# API 参考：威胁情报生命周期审计

## API 详情
PyMISP：get_event()、add_event()、search()；stix2：Indicator、Malware、Bundle

## 安装
```bash
pip install pymisp stix2
```

## 库

| 库 | 用途 |
|---------|-----|
| `pymisp` | pymisp 客户端/SDK |
| `stix2` | stix2 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API 密钥 | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
