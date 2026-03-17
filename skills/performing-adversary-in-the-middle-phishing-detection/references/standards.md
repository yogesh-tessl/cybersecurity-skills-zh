# 标准与参考资料：AiTM 钓鱼检测

## MITRE ATT&CK 参考
- **T1557**：中间人攻击（Adversary-in-the-Middle）
- **T1539**：窃取 Web 会话 Cookie
- **T1550.004**：使用替代认证材料：Web 会话 Cookie
- **T1566.002**：钓鱼：鱼叉式钓鱼链接
- **T1114.003**：邮件收集：邮件转发规则
- **T1098.005**：账户操控：设备注册

## AiTM 钓鱼即服务（PhaaS）现状（2025 年）
- 2025 年 1-2 月检测到超过 100 万次 PhaaS 攻击（Barracuda 数据）
- Tycoon 2FA 最为普遍，其次是 EvilProxy 和 Evilginx
- 从 QR 码转向 HTML 附件和 SVG 文件
- 从入侵到创建收件箱规则的平均时间：不到 30 分钟

## 检测规则类别
| 规则 | 数据源 | 置信度 |
|---|---|---|
| 会话 IP 不匹配 | Azure AD 登录日志 | 高 |
| 不可能旅行 | Azure AD + 会话日志 | 高 |
| 认证后创建收件箱规则 | Exchange 审计日志 | 高 |
| 高风险登录后添加新 MFA 方法 | Azure AD 审计 | 中 |
| 认证后 OAuth 授权 | Azure AD 审计 | 中 |
| 代理 CDN 模式 | Web 代理日志 | 中 |
| 新域名钓鱼页面 | DNS + CT 日志 | 低 |

## 抗钓鱼 MFA 标准
- **FIDO2 WebAuthn**：源绑定认证防止 AiTM
- **基于证书的认证**：与设备绑定的客户端证书
- **Windows Hello for Business**：硬件绑定凭据
- **NIST SP 800-63B AAL3**：抗钓鱼认证器要求
