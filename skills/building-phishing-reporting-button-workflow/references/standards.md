# 标准与参考：构建钓鱼邮件举报按钮工作流

## MITRE ATT&CK 参考
- **T1566.001**：钓鱼（Phishing）：鱼叉式钓鱼附件
- **T1566.002**：钓鱼：鱼叉式钓鱼链接
- **T1204**：用户执行（User Execution）
- **D3-RERE**：用户举报（MITRE D3FEND）

## 行业标准
- **NIST SP 800-61 Rev.2**：计算机安全事件处理指南
- **CIS Controls v8 Control 14**：安全意识和技能培训
- **ISO 27001 A.6.3**：信息安全意识、教育与培训

## 举报平台对比
| 平台 | 类型 | 集成 | 自动分诊 |
|---|---|---|---|
| Microsoft Report Button | 内置 | M365 原生 | 通过 Sentinel/API |
| Cofense Reporter + Triage | 第三方 | M365、Google | 是（Cofense Triage） |
| KnowBe4 PAB | 第三方 | M365、Google | 是（KMSAT） |
| Proofpoint CLEAR | 第三方 | M365、Google | 是（内置） |
| Hoxhunt | 第三方 | M365、Google | 是（AI 驱动） |

## 关键指标
- **举报率（Report Rate）**：钓鱼模拟被举报的百分比（目标：>70%）
- **平均分诊时间（Mean Time to Triage）**：从举报到分类的时间（目标：<10 分钟）
- **误报率（False Positive Rate）**：被举报为钓鱼的合法邮件
- **威胁发现率（Threat Catch Rate）**：首先通过用户举报发现的真实威胁
- **举报准确率（Reporter Accuracy）**：举报内容中实际威胁的百分比
