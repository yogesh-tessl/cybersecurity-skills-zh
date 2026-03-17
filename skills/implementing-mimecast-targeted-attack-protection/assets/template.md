# Mimecast 定向威胁防护（Targeted Threat Protection）部署模板

## TTP 策略配置
| 模块 | 状态 | 模式 | 范围 |
|---|---|---|---|
| URL Protect | | 重写 + 预投递保留 | 所有入站 |
| Attachment Protect | | 动态沙箱 | 所有入站 |
| Impersonation Protect（默认） | | 命中3次 | 所有入站 |
| Impersonation Protect（VIP） | | 命中1次 | VIP 发件人 |
| Internal Email Protect | | URL + 附件扫描 | 归档邮件 |

## 仿冒防护 VIP 名单
| 姓名 | 职位 | 邮箱 | 域名 |
|---|---|---|---|
| | CEO | | |
| | CFO | | |
| | CTO | | |
| | 财务副总裁 | | |
| | 总法律顾问 | | |

## 部署阶段
- [ ] 阶段1：配置 URL Protect（试点组）
- [ ] 阶段2：配置 Attachment Protect（试点组）
- [ ] 阶段3：配置带 VIP 名单的 Impersonation Protect
- [ ] 阶段4：通过归档启用 Internal Email Protect
- [ ] 阶段5：向所有用户推广
- [ ] 阶段6：根据误报反馈调优策略

## 验证检查清单
- [ ] URL Protect 重写测试邮件中的链接
- [ ] URL 预投递保留阻止武器化链接
- [ ] Attachment Protect 沙箱处理 EICAR 测试文件
- [ ] Impersonation Protect 标记测试 BEC 邮件
- [ ] Internal Email Protect 检测测试内部钓鱼邮件
- [ ] 威胁仪表板显示检测指标
