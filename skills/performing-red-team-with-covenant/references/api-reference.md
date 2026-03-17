# API 参考：使用 Covenant C2 执行红队操作

## Covenant REST API 端点

| 端点 | 方法 | 用途 |
|------|------|------|
| /api/users/login | POST | 认证并获取 JWT 令牌 |
| /api/listeners | GET | 列出所有监听器 |
| /api/listeners/http | POST | 创建 HTTP 监听器 |
| /api/grunts | GET | 列出所有 Grunt（代理） |
| /api/grunts/{id}/interact | POST | 在 Grunt 上执行任务 |
| /api/grunttasks/{id} | GET | 获取任务输出 |
| /api/launchers/binary | PUT | 生成二进制启动器 |
| /api/launchers/powershell | PUT | 生成 PowerShell 启动器 |
| /api/launchers/msbuild | PUT | 生成 MSBuild 启动器 |

## 认证

```json
POST /api/users/login
{"userName": "admin", "password": "pass"}

Response: {"covenantToken": "eyJhbGciOi..."}
Header: Authorization: Bearer <token>
```

## 监听器配置

| 字段 | 类型 | 描述 |
|------|------|------|
| name | string | 监听器显示名称 |
| bindAddress | string | 绑定的 IP（0.0.0.0 表示所有接口） |
| bindPort | int | Grunt 回调端口 |
| connectAddresses | array | Grunt 的回调地址 |
| listenerTypeId | int | 1=HTTP，2=Bridge |

## Grunt 状态值

| 状态 | 描述 |
|------|------|
| Uninitialized | Grunt 已创建但未连接 |
| Stage0 | 已收到初始回调 |
| Stage1 | 密钥交换进行中 |
| Stage2 | 完全分段并激活 |
| Active | 已连接并准备好执行任务 |
| Lost | 超过心跳检测阈值 |

## 内置任务

| 任务 | 描述 |
|------|------|
| WhoAmI | 当前用户身份 |
| GetHostname | 目标主机名 |
| ListDirectory | 目录列表 |
| Download | 从目标检索文件 |
| Upload | 向目标上传文件 |
| PowerShell | 执行 PowerShell 命令 |
| Assembly | 加载并执行 .NET 程序集 |
| Mimikatz | 凭据提取 |

## 参考资料

- Covenant GitHub: https://github.com/cobbr/Covenant
- Covenant Wiki: https://github.com/cobbr/Covenant/wiki
- Covenant API 文档：Swagger UI at https://<host>:7443/swagger
- Netwrix 教程: https://netwrix.com/en/resources/blog/covenant-c2-tutorial/
