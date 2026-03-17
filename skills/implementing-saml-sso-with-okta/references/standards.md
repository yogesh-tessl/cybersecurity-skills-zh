# 标准与参考资料 - 使用 Okta 实施 SAML SSO

## SAML 2.0 标准
- **OASIS SAML 2.0 核心规范**：定义断言、协议、绑定和配置文件
  - http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
- **SAML 2.0 绑定**：HTTP 重定向、HTTP POST、HTTP Artifact、SOAP
  - http://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
- **SAML 2.0 配置文件**：Web 浏览器 SSO 配置文件、单点登出配置文件
  - http://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf

## NIST 标准
- **NIST SP 800-63B**：数字身份指南 - 认证与生命周期管理
  - https://pages.nist.gov/800-63-3/sp800-63b.html
- **NIST SP 800-53 Rev 5**：安全与隐私控制
  - IA-2：识别与认证（组织用户）
  - IA-8：识别与认证（非组织用户）
  - AC-3：访问执行
  - AU-3：审计记录内容
  - SC-23：会话真实性
- **NIST SP 1800-35**：实施零信任（Zero Trust）架构
  - https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1800-35.pdf

## Okta 文档
- **Okta SAML 集成指南**：https://developer.okta.com/docs/guides/build-sso-integration/saml2/main/
- **理解 Okta 中的 SAML**：https://developer.okta.com/docs/concepts/saml/
- **Okta SAML 应用配置**：https://help.okta.com/en-us/content/topics/apps/apps-about-saml.htm

## 安全最佳实践
- **OWASP SAML 安全备忘录**：涵盖 SAML 签名包装攻击、XML 注入
- **SSO 最佳实践 2025**：SHA-256 强制执行、断言加密、证书轮换
  - https://clerk.com/articles/sso-best-practices-for-secure-scalable-logins

## XML 安全标准
- **XML 签名（XMLDSig）**：W3C XML 数字签名标准
- **XML 加密**：W3C XML 内容加密标准
- **XML 规范化（C14N）**：签名验证一致性所必需的标准

## 合规框架
- **SOC 2 Type II**：通过 SSO 实现逻辑访问控制
- **ISO 27001**：A.9.4.2 安全登录程序
- **PCI DSS 4.0**：要求 8 - 识别用户并认证访问
