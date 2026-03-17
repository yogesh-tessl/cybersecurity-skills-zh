# API 参考：使用 Delinea Secret Server 实施 PAM

## 依赖库

### requests（REST API 的 HTTP 客户端）
- **安装**：`pip install requests`
- 用于与 Secret Server REST API v1 交互

## Secret Server REST API

### 认证
- **端点**：`POST /oauth2/token`
- **授权类型**：`password`
- **参数**：`username`、`password`、`domain`（可选）
- **返回**：`access_token`（Bearer 令牌）

### 密钥 API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/secrets` | GET | 搜索/列出密钥 |
| `/api/v1/secrets/{id}` | GET | 按 ID 获取密钥 |
| `/api/v1/secrets` | POST | 创建新密钥 |
| `/api/v1/secrets/{id}` | PUT | 更新密钥 |
| `/api/v1/secrets/{id}/change-password` | POST | 触发密码轮换 |
| `/api/v1/secrets/{id}/check-out` | POST | 检出以独占访问 |
| `/api/v1/secrets/{id}/check-in` | POST | 释放已检出的密钥 |
| `/api/v1/secrets/{id}/audits` | GET | 密钥审计跟踪 |
| `/api/v1/secrets/{id}/fields/{slug}` | GET | 获取特定字段值 |

### 文件夹 API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/folders` | GET | 列出文件夹 |
| `/api/v1/folders/{id}` | GET | 获取文件夹详情 |
| `/api/v1/folders` | POST | 创建文件夹 |

### 管理 API

| 端点 | 方法 | 描述 |
|----------|--------|-------------|
| `/api/v1/users` | GET | 列出用户 |
| `/api/v1/roles` | GET | 列出角色 |
| `/api/v1/secret-templates` | GET | 列出密钥模板 |
| `/api/v1/configuration/general` | GET | 服务器配置 |

## 常见密钥模板
- **Windows 账户**：域、用户名、密码
- **Unix 账户（SSH）**：主机、用户名、私钥
- **SQL Server 账户**：服务器、数据库、用户名、密码
- **Web 密码**：URL、用户名、密码

## 搜索过滤器
- `filter.searchText` — 关键词搜索
- `filter.folderId` — 按文件夹过滤
- `filter.secretTemplateId` — 按模板过滤
- `filter.includeSubFolders` — 包含嵌套文件夹

## 外部参考
- Secret Server REST API：https://docs.delinea.com/online-help/secret-server/api-scripting/rest-api-reference/
- Secret Server SDK：https://github.com/DelineaXPM/python-tss-sdk
- PAM 最佳实践：https://docs.delinea.com/online-help/secret-server/
