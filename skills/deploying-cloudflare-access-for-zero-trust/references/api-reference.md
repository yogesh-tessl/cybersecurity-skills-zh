# Cloudflare Access 零信任 — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| requests | `pip install requests` | Cloudflare API v4 客户端 |

## Cloudflare Access API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| GET | `/accounts/{id}/access/apps` | 列出访问应用 |
| GET | `/accounts/{id}/access/apps/{id}/policies` | 列出应用策略 |
| GET | `/accounts/{id}/access/groups` | 列出访问组 |
| GET | `/accounts/{id}/access/identity_providers` | 列出 IdP 配置 |
| GET | `/accounts/{id}/access/service_tokens` | 列出服务令牌 |
| POST | `/accounts/{id}/access/apps` | 创建应用 |
| PUT | `/accounts/{id}/access/apps/{id}` | 更新应用 |

## 认证

```python
headers = {
    "Authorization": "Bearer <api_token>",
    "Content-Type": "application/json"
}
```

## 访问策略规则类型

| 规则 | 描述 |
|------|------|
| `include` | 必须匹配（组内 OR 逻辑）|
| `exclude` | 不得匹配 |
| `require` | 必须匹配（AND 逻辑）|

## 外部参考

- [Cloudflare Access API](https://developers.cloudflare.com/api/operations/access-applications-list-access-applications)
- [Cloudflare Zero Trust 文档](https://developers.cloudflare.com/cloudflare-one/)
- [cloudflare Python SDK](https://github.com/cloudflare/cloudflare-python)
