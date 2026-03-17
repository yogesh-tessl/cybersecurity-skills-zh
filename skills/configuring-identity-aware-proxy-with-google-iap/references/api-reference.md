# Google Identity-Aware Proxy（IAP）— API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| google-cloud-iap | `pip install google-cloud-iap` | IAP 管理和设置管理 |
| google-cloud-resource-manager | `pip install google-cloud-resource-manager` | GCP 项目枚举 |

## 关键 IAP 客户端方法

| 方法 | 描述 |
|------|------|
| `IdentityAwareProxyAdminServiceClient()` | 创建 IAP 管理客户端 |
| `get_iap_settings(name=)` | 获取资源的 IAP 配置 |
| `update_iap_settings(iap_settings=, update_mask=)` | 更新 IAP 设置 |
| `get_iam_policy(resource=)` | 获取 IAP IAM 绑定 |
| `set_iam_policy(resource=, policy=)` | 设置 IAP IAM 绑定 |
| `list_tunnel_dest_groups(parent=)` | 列出 TCP 转发隧道组 |

## IAP IAM 角色

| 角色 | 描述 |
|------|------|
| `roles/iap.httpsResourceAccessor` | 访问 IAP 保护的 Web 资源 |
| `roles/iap.tunnelResourceAccessor` | 访问 IAP TCP 转发隧道 |
| `roles/iap.admin` | 完整的 IAP 管理权限 |

## gcloud CLI 命令

```bash
gcloud iap web enable --resource-type=app-engine
gcloud iap tcp enable --resource-type=compute --dest-group=GROUP
gcloud iap web get-iam-policy --project=PROJECT
gcloud compute ssh INSTANCE --tunnel-through-iap
```

## 外部参考

- [Google IAP 文档](https://cloud.google.com/iap/docs)
- [google-cloud-iap Python 参考](https://cloud.google.com/python/docs/reference/iap/latest)
- [IAP 程序化认证](https://cloud.google.com/iap/docs/authentication-howto)
