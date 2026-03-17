# 标准与参考：使用 GoPhish 进行钓鱼模拟（Phishing Simulation with GoPhish）

## 法律与合规框架
- **计算机欺诈和滥用法（Computer Fraud and Abuse Act，CFAA）**：开展模拟前须获得书面授权
- **GDPR（欧盟）**：处理员工电子邮件地址和点击数据的数据保护要求
- **CCPA（加利福尼亚州）**：员工数据隐私注意事项
- **公司可接受使用政策**：模拟须与组织策略保持一致

## 行业标准
- **NIST SP 800-50**：构建信息技术安全意识与培训项目（Building an Information Technology Security Awareness and Training Program）
- **NIST SP 800-16**：信息技术安全培训要求（Information Technology Security Training Requirements）
- **SANS 安全意识成熟度模型**：五个级别，从不存在到指标框架
- **ISO 27001:2022**：A.6.3 — 信息安全意识、教育与培训

## MITRE ATT&CK 参考
- **T1566.001**：钓鱼：鱼叉式钓鱼附件（Phishing: Spearphishing Attachment）
- **T1566.002**：钓鱼：鱼叉式钓鱼链接（Phishing: Spearphishing Link）
- **T1598**：信息钓鱼（Phishing for Information）
- **T1204.001**：用户执行：恶意链接（User Execution: Malicious Link）
- **T1204.002**：用户执行：恶意文件（User Execution: Malicious File）

## GoPhish 技术参考

### API 端点
| 端点 | 方法 | 描述 |
|---|---|---|
| `/api/campaigns/` | GET | 列出所有活动 |
| `/api/campaigns/` | POST | 创建新活动 |
| `/api/campaigns/{id}` | GET | 获取活动详情 |
| `/api/campaigns/{id}/results` | GET | 获取活动结果 |
| `/api/campaigns/{id}/summary` | GET | 获取活动摘要 |
| `/api/templates/` | GET/POST | 管理邮件模板 |
| `/api/pages/` | GET/POST | 管理落地页 |
| `/api/smtp/` | GET/POST | 管理发送配置 |
| `/api/groups/` | GET/POST | 管理用户组 |
| `/api/import/email` | POST | 导入邮件模板 |
| `/api/import/site` | POST | 导入/克隆网站 |

### 活动事件类型
| 事件 | 描述 |
|---|---|
| Email Sent | 邮件已投递至目标 |
| Email Opened | 追踪像素已加载 |
| Clicked Link | 用户点击了钓鱼链接 |
| Submitted Data | 用户输入了凭据 |
| Email Reported | 用户通过插件举报 |

## 钓鱼模拟最佳实践
1. **始终获得高层管理的书面授权**
2. **与 IT/安全团队协调**，将模拟基础设施加入白名单
3. **从易于识别的钓鱼邮件开始**，逐步提高难度
4. **切勿惩罚失败的员工** — 专注于教育培训
5. **在用户交互后立即提供培训**
6. **定期开展活动**（每月/每季度），以维持持续的安全意识
7. **在活动类型上多样化**（凭据收集、附件、链接）
8. **在法律要求时尊重退出申请**
9. **保护活动数据** — 将点击/提交数据视为敏感信息
10. **尽可能在部门层面匿名报告指标**
