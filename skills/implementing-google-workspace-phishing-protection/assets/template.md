# Google Workspace 钓鱼防护（Phishing Protection）配置模板

## 安全设置检查清单
- [ ] 已启用域名仿冒防护
- [ ] 已启用员工姓名仿冒防护
- [ ] 已启用增强预投递扫描
- [ ] 已启用加密附件防护
- [ ] 已启用脚本附件防护
- [ ] 已启用异常附件类型防护
- [ ] 已启用增强安全浏览
- [ ] 已启用安全沙箱（企业版）

## 高级保护计划注册
| 用户 | 角色 | 已注册 APP | FIDO2 密钥 |
|---|---|---|---|
| | 超级管理员 | | |
| | CEO | | |
| | CFO | | |
| | 财务副总裁 | | |

## 身份验证配置
| 协议 | 状态 | 记录 |
|---|---|---|
| SPF | | v=spf1 include:_spf.google.com -all |
| DKIM | | google._domainkey.{domain} |
| DMARC | | v=DMARC1; p=reject; rua=... |
