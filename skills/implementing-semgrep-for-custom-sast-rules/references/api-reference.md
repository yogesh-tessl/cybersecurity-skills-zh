# API 参考：Semgrep 自定义 SAST 规则审计

## API 详情
semgrep --config=auto --json --output=report.json，自定义规则 YAML，基于模式

## 安装
```bash
pip install subprocess pathlib
```

## 库

| 库 | 用途 |
|---------|-----|
| `subprocess` | subprocess 客户端/SDK |
| `pathlib` | pathlib 客户端/SDK |

## 认证

| 方法 | 请求头 |
|--------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
