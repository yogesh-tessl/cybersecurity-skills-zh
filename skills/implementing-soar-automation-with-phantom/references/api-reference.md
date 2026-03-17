# API 参考：使用 Phantom 实施 SOAR 自动化

## 依赖库

### requests（SOAR REST API 的 HTTP 客户端）
- **安装**：`pip install requests`
- 认证：使用 API Token 的 `ph-auth-token` 请求头

## Splunk SOAR REST API

### 剧本

| 端点 | 方法 | 说明 |
|------|------|------|
| `/rest/playbook` | GET | 列出所有剧本 |
| `/rest/playbook/{id}` | GET | 获取剧本详情 |
| `/rest/playbook_run` | POST | 执行剧本 |

### 容器（事件/事件）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/rest/container` | GET | 列出容器 |
| `/rest/container` | POST | 创建新容器 |
| `/rest/container/{id}` | GET | 获取容器详情 |
| `/rest/container/{id}` | POST | 更新容器 |

### 构件（IOC）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/rest/artifact` | POST | 向容器添加构件 |
| `/rest/artifact/{id}` | GET | 获取构件详情 |
| CEF 字段：`sourceAddress`、`destinationAddress`、`fileHash`、`fileName` |

### 动作

| 端点 | 方法 | 说明 |
|------|------|------|
| `/rest/action_run` | POST | 在资产上运行动作 |
| `/rest/action_run/{id}` | GET | 获取动作结果 |
| `/rest/app` | GET | 列出已安装应用 |
| `/rest/asset` | GET | 列出已配置资产 |

### 系统

| 端点 | 方法 | 说明 |
|------|------|------|
| `/rest/system_info` | GET | 系统版本和状态 |
| `/rest/ph_user` | GET | 列出 SOAR 用户 |

## 常见应用动作

| 应用 | 动作 | 说明 |
|------|------|------|
| VirusTotal | `file_reputation` | 检查哈希信誉 |
| VirusTotal | `url_reputation` | 检查 URL 安全性 |
| CrowdStrike | `contain_device` | 网络隔离主机 |
| ActiveDirectory | `disable_user` | 禁用 AD 账户 |
| ServiceNow | `create_ticket` | 创建事件工单 |
| Exchange | `quarantine_email` | 隔离钓鱼邮件 |
| Splunk | `run_query` | 执行 SPL 搜索 |

## 剧本类型
- **自动化**：完全自动化，无需分析师输入
- **调查**：富化并包含分析师决策门控
- **响应**：带审批提示的遏制动作
- **报告**：数据收集和通知

## 外部参考
- SOAR REST API：https://docs.splunk.com/Documentation/SOAR/current/PlatformAPI/
- 剧本指南：https://docs.splunk.com/Documentation/SOAR/current/DevelopPlaybooks/
- 应用开发：https://docs.splunk.com/Documentation/SOAR/current/DevelopApps/
- Splunkbase 应用：https://splunkbase.splunk.com/apps/#/product/soar
