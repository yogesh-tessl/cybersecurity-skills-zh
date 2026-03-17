# 标准与参考 — 使用 EvilGinx3 实施初始访问（EvilGinx3 Initial Access）

## MITRE ATT&CK 参考

| 技术 ID | 名称 | 战术 |
|-------------|------|--------|
| T1566.002 | 钓鱼：鱼叉式钓鱼链接（Phishing: Spearphishing Link） | 初始访问（Initial Access） |
| T1557 | 中间人攻击（Adversary-in-the-Middle） | 凭据访问（Credential Access） |
| T1539 | 窃取 Web 会话 Cookie（Steal Web Session Cookie） | 凭据访问（Credential Access） |
| T1078 | 有效账户（Valid Accounts） | 初始访问、持久化（Initial Access, Persistence） |
| T1556 | 修改认证过程（Modify Authentication Process） | 凭据访问（Credential Access） |
| T1550.004 | 使用替代认证材料：Web 会话 Cookie（Use Alternate Authentication Material: Web Session Cookie） | 横向移动（Lateral Movement） |

## 行业标准

- **PTES** — 预约定（Pre-Engagement）与情报收集（Intelligence Gathering）阶段
- **OWASP 测试指南** — 认证测试（Authentication Testing）
- **NIST SP 800-63B** — 数字身份指南：认证（Digital Identity Guidelines: Authentication）
- **CISA 通告 AA22-277A** — 威胁行为者利用 MFA 绕过技术（Threat Actors Exploiting MFA Bypass Techniques）

## 官方资源

- EvilGinx 项目：https://github.com/kgretzky/evilginx2
- GoPhish：https://getgophish.com/
- EvilGoPhish：https://github.com/fin3ss3g0d/evilgophish
- 证书透明度日志（Certificate Transparency Logs）：https://crt.sh

## 研究论文

- 微软 Storm-1167 AiTM 钓鱼攻击活动分析（2023）
- Deepwatch：捕获钓鱼 — 检测 Evilginx 与 AiTM
- BDO Security：将 MFA 钓鱼作为红队演练初始访问手段
