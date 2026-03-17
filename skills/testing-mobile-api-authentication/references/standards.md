# 标准参考：移动端 API 认证测试（Mobile API Authentication Testing）

## OWASP 移动端 Top 10 2024

| OWASP ID | 风险 | 测试重点 |
|----------|------|---------------|
| M1 | 凭据使用不当（Improper Credential Usage） | 硬编码 API 密钥、凭据传输 |
| M3 | 不安全的认证/授权（Insecure Authentication/Authorization） | 认证绕过、IDOR、权限提升 |

## OWASP API 安全 Top 10 2023

| API 风险 | 测试用例 |
|----------|-----------|
| API1：对象级授权失效（Broken Object Level Authorization） | 修改对象 ID，测试跨用户访问 |
| API2：认证失效（Broken Authentication） | JWT 漏洞、令牌重放、会话管理 |
| API3：对象属性级授权失效（Broken Object Property Level Auth） | 批量赋值、属性级访问 |
| API5：功能级授权失效（Broken Function Level Authorization） | 使用用户令牌访问管理员端点 |

## OWASP MASVS v2.0 — MASVS-AUTH

| 控制项 | 测试方法 |
|---------|-------------|
| MASVS-AUTH-1 | 验证所有敏感端点上的认证执行 |
| MASVS-AUTH-2 | 测试令牌生成、验证和撤销 |
| MASVS-AUTH-3 | 评估多因素认证实施 |

## CWE 映射

| CWE | 标题 | 测试 |
|-----|-------|------|
| CWE-287 | 认证不当（Improper Authentication） | 端点缺少认证 |
| CWE-639 | 通过用户控制的密钥绕过授权（Authorization Bypass Through User-Controlled Key） | IDOR 测试 |
| CWE-798 | 使用硬编码凭据（Hardcoded Credentials） | APK/IPA 中的 API 密钥 |
| CWE-613 | 会话过期不足（Insufficient Session Expiration） | 令牌生命周期测试 |
| CWE-384 | 会话固定（Session Fixation） | 认证前令牌复用 |
