# AiTM 钓鱼检测模板

## 抗钓鱼 MFA 部署
| 用户群组 | MFA 方式 | 是否抵抗 AiTM | 状态 |
|---|---|---|---|
| 全局管理员 | FIDO2 安全密钥 | 是 | |
| 特权管理员 | Windows Hello for Business | 是 | |
| 财务/人力资源 | FIDO2 安全密钥 | 是 | |
| 所有用户 | Microsoft Authenticator（数字匹配） | 部分 | |

## 防 AiTM 条件访问策略
| 策略 | 条件 | 动作 | 状态 |
|---|---|---|---|
| 要求托管设备 | 所有云应用 | 非托管则阻断 | |
| 阻断匿名代理 | 登录风险 | 阻断 | |
| 要求抗钓鱼 MFA | 管理员角色 | 强制 FIDO2 | |
| Token 绑定 | 敏感应用 | 绑定至设备 | |
| 持续访问评估（CAE） | Exchange/SharePoint | 启用 CAE | |

## AiTM 检测规则
| 规则 | 数据源 | 告警优先级 |
|---|---|---|
| 10 分钟内会话 IP 不匹配 | Azure AD 登录日志 | 严重 |
| 不可能旅行（Impossible Travel） | Azure AD 登录日志 | 高 |
| 认证后创建收件箱规则 | Exchange 审计日志 | 高 |
| 高风险登录后 OAuth 授权 | Azure AD 审计日志 | 高 |
| 来自新 IP 的新 MFA 方式 | Azure AD 审计日志 | 中 |
| 连接到 PhaaS 基础设施 | Web 代理日志 | 中 |

## 事件响应联系人
| 角色 | 姓名 | 联系方式 |
|---|---|---|
| SOC 负责人 | | |
| 身份团队 | | |
| 邮件安全 | | |
