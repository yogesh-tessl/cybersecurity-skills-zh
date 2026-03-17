# Zscaler Private Access ZTNA — API 参考

## 库

| 库 | 安装 | 用途 |
|----|------|------|
| requests | `pip install requests` | ZPA REST API 客户端 |
| zscaler-sdk-python | `pip install zscaler-sdk-python` | 官方 Zscaler Python SDK |

## ZPA API 端点

| 方法 | 端点 | 描述 |
|------|------|------|
| POST | `/signin` | 认证并获取 bearer token |
| GET | `/mgmtconfig/v1/admin/customers/{id}/application` | 列出应用程序段 |
| GET | `/mgmtconfig/v1/admin/customers/{id}/connector` | 列出 App Connector |
| GET | `/mgmtconfig/v1/admin/customers/{id}/serverGroup` | 列出服务器组 |
| GET | `/mgmtconfig/v1/admin/customers/{id}/policySet/rules` | 列出访问策略 |
| GET | `/mgmtconfig/v1/admin/customers/{id}/segmentGroup` | 列出段组 |

## ZPA 核心概念

| 组件 | 描述 |
|------|------|
| App Segment（应用程序段）| 包含域名/IP 和端口范围的应用程序定义 |
| App Connector | 代理应用程序连接的本地 Agent |
| Server Group（服务器组）| 连接器后方的应用服务器组 |
| Access Policy（访问策略）| 定义哪些用户可以访问哪些应用程序段的规则 |
| Segment Group（段组）| 应用程序段的逻辑分组 |

## 外部参考

- [ZPA API 文档](https://help.zscaler.com/zpa/api)
- [Zscaler SDK Python](https://github.com/zscaler/zscaler-sdk-python)
- [ZPA 管理指南](https://help.zscaler.com/zpa)
