# API 参考：AWS ScoutSuite 安全审计代理

## API 详情
scout --provider aws --report-dir output, boto3.client('iam'), finding analysis

## 安装
```bash
pip install boto3 subprocess
```

## 库

| 库 | 用途 |
|---------|-----|
| `boto3` | boto3 |
| `subprocess` | subprocess |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```
