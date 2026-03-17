# API 参考：in-toto 供应链安全审计

## API 详情
in-toto-run、in-toto-verify、布局创建、执行者密钥、供应链步骤

## 安装
```bash
pip install subprocess
```

## 库

| 库 | 用途 |
|---------|-----|
| `subprocess` | subprocess 客户端/SDK |

## 认证

| 方式 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
