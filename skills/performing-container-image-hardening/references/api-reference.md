# API 参考：容器镜像加固审计代理

## API 详情
trivy image --format json、docker inspect、Dockerfile 静态分析、基础镜像分析

## 安装
```bash
pip install subprocess
```

## 库

| 库 | 用途 |
|---------|-----|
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
