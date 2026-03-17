# Proofpoint 邮件安全网关部署模板

## 部署前检查清单
- [ ] Proofpoint 许可证类型已确认（PPS / PoD）
- [ ] 当前 MX 记录已记录
- [ ] 所有合法发件来源已清点
- [ ] SPF 记录已更新包含 Proofpoint
- [ ] DKIM 密钥已生成并发布 DNS 记录
- [ ] DMARC 记录已配置为监控模式
- [ ] 防火墙规则已更新以允许 Proofpoint IP 范围
- [ ] Microsoft 365 / Google Workspace 连接器已配置

## 策略配置
| 策略 | 范围 | 动作 | 状态 |
|---|---|---|---|
| 反垃圾邮件（入站） | 所有用户 | 高置信度则隔离 | |
| 反病毒 | 所有用户 | 拦截并通知管理员 | |
| 仿冒检测 | VIP 名单 | 隔离并告警 SOC | |
| URL Defense | 所有用户 | 重写并在点击时沙箱 | |
| 附件 Defense | 所有用户 | 对可疑类型进行沙箱 | |
| TRAP 自动撤回 | 所有用户 | 投递后撤回威胁邮件 | |
| DLP（出站） | 所有用户 | 拦截并通知主管 | |

## VIP 保护名单
| 姓名 | 职位 | 邮箱 | 是否已保护 |
|---|---|---|---|
| | CEO | | 是 |
| | CFO | | 是 |
| | CTO | | 是 |
| | VP Finance | | 是 |

## MX 记录迁移
| 记录类型 | 优先级 | 旧值 | 新值 |
|---|---|---|---|
| MX | 10 | | {org}.mail.protection.proofpoint.com |

## 部署后验证
- [ ] 测试入站邮件通过 Proofpoint 正常投递
- [ ] 验证邮件头显示 Proofpoint 处理标记
- [ ] 测试入站链接的 URL Defense 重写
- [ ] 使用 EICAR 测试文件测试附件 Defense
- [ ] 验证 TRAP 可以撤回已投递邮件
- [ ] 确认隔离摘要通知正常工作
- [ ] 验证出站邮件的 SPF/DKIM/DMARC 通过
- [ ] 48 小时后审查误报率
