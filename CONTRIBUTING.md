# 贡献指南

## 如何添加新技能

1. 创建新目录：`skills/your-skill-name/`
2. 添加包含必需 YAML frontmatter 的 `SKILL.md` 文件：
   ```yaml
   ---
   name: your-skill-name
   description: >-
     清晰描述此技能的功能以及 AI Agent 何时应激活它。
     包含关键词以便发现。
   domain: cybersecurity
   subdomain: [分类]
   tags: [tag1, tag2, tag3]
   version: "1.0"
   author: your-github-username
   license: Apache-2.0
   ---
   ```
3. 使用以下章节在 Markdown 正文中编写清晰的分步说明：
   - ## 适用场景
   - ## 前置条件
   - ## 工作流程（带有真实命令的编号步骤）
   - ## 核心概念（表格）
   - ## 工具与系统
   - ## 常见场景
   - ## 输出格式
4. （可选）添加支持文件：
   - `references/standards.md` — 真实的标准编号、CVE 引用、NIST/MITRE 链接
   - `references/workflows.md` — 深度技术流程
   - `scripts/process.py` — 可运行的辅助脚本
   - `assets/template.md` — 实际填充的检查清单/模板
5. 提交 PR，标题格式：`Add skill: your-skill-name`

## 技能质量检查清单
- [ ] 名称为小写连字符格式（kebab-case），1-64 个字符
- [ ] 描述清晰且包含 Agent 发现关键词
- [ ] 说明可操作，包含真实的命令和工具名称
- [ ] 域和子域设置正确
- [ ] 标签包含相关工具、框架和技术

## 子领域列表
为您的技能选择最合适的子领域：
- web-application-security — Web 应用安全
- network-security — 网络安全
- penetration-testing — 渗透测试
- red-teaming — 红队演练
- digital-forensics — 数字取证
- malware-analysis — 恶意软件分析
- threat-intelligence — 威胁情报
- cloud-security — 云安全
- container-security — 容器安全
- identity-access-management — 身份与访问管理
- cryptography — 密码学
- vulnerability-management — 漏洞管理
- compliance-governance — 合规治理
- zero-trust-architecture — 零信任架构
- ot-ics-security — OT/ICS 安全
- devsecops — DevSecOps
- soc-operations — SOC 运营
- incident-response — 事件响应
- phishing-defense — 钓鱼防御
- ransomware-defense — 勒索软件防御
- api-security — API 安全
- mobile-security — 移动安全
- endpoint-security — 终端安全
- threat-hunting — 威胁狩猎

## 行为准则
本项目遵循[贡献者公约](CODE_OF_CONDUCT.md)。参与即表示您同意遵守此准则。

## 许可证
提交贡献即表示您同意您的贡献将以 Apache-2.0 许可证授权。
