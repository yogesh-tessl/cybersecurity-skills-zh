# Duo MFA 配置 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| duo_client | `pip install duo_client` | 官方 Duo Python SDK |
| requests | `pip install requests` | HTTP 客户端用于 Admin API |

## Duo Admin API 端点

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| GET | `/admin/v1/users` | 列出所有用户及注册状态 |
| GET | `/admin/v1/users/{user_id}` | 获取用户详情和设备 |
| GET | `/admin/v1/info/summary` | 账户概要（用户数量、集成数） |
| GET | `/admin/v2/logs/authentication` | 认证日志（v2 带分页） |
| POST | `/admin/v1/users/enroll` | 注册新用户进行 MFA |
| POST | `/admin/v1/users/{id}/bypass_codes` | 生成绕过码 |

## 认证（HMAC 签名）

```python
import duo_client
admin_api = duo_client.Admin(
    ikey="DIXXXXXXXXXXXXXXXXXX",
    skey="YourSecretKey",
    host="api-XXXXXXXX.duosecurity.com"
)
users = admin_api.get_users()
```

## 用户状态值

| 状态 | 描述 |
|--------|-------------|
| active | 用户已注册，可以认证 |
| bypass | MFA 已绕过——安全风险 |
| disabled | 用户账户已禁用 |
| locked_out | 因失败尝试次数过多而临时锁定 |

## 外部参考

- [Duo Admin API 参考](https://duo.com/docs/adminapi)
- [duo_client Python SDK](https://github.com/duosecurity/duo_client_python)
- [Duo Auth API](https://duo.com/docs/authapi)
