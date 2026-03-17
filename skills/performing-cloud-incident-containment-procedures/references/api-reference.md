# API 参考：云事件遏制 Agent

## API 详情
EC2: stop_instances, modify_instance_attribute；IAM: update_access_key；SG: revoke_ingress

## 安装
```bash
pip install boto3
```

## 库

| 库 | 用途 |
|----|------|
| `boto3` | AWS SDK |

## 认证

| 方法 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```
