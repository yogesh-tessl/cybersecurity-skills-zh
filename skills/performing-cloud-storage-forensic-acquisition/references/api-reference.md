# API 参考：云存储取证获取 Agent

## API 详情
S3: list_objects_v2、get_object、get_bucket_versioning；GCS: list_blobs、download_blob

## 安装
```bash
pip install boto3
```

## 库

| 库 | 用途 |
|---|------|
| `boto3` | AWS S3 存储桶访问和对象下载 |

## 认证

| 方法 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "target": "URL", "findings": [], "risk_level": "HIGH"}
```
