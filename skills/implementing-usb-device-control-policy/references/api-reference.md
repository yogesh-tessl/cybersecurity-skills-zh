# API 参考：USB 设备控制策略审计

## API 详情
PowerShell：Get-PnpDevice、udevadm info、注册表 HKLM USB 控制、设备白名单

## 安装
```bash
pip install requests
```

## 库

| 库 | 用途 |
|----|------|
| `subprocess` | 子进程客户端/SDK |

## 认证

| 方法 | 请求头 |
|------|--------|
| Bearer Token | `Authorization: Bearer <token>` |
| API Key | `X-API-Key: <key>` |

## 输出格式
```json
{"timestamp": "ISO-8601", "findings": [], "risk_level": "HIGH"}
```
