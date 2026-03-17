# 密码学审计报告模板

## 执行摘要

| 指标 | 值 |
|--------|-------|
| 目标 | [应用名称] |
| 扫描日期 | [Date] |
| 整体风险 | [CRITICAL/HIGH/MEDIUM/LOW] |
| 发现总数 | [Count] |
| 严重 | [Count] |
| 高危 | [Count] |
| 中危 | [Count] |
| 低危 | [Count] |

## 审计范围

- [ ] 源代码审查（Python、JavaScript、Java、Go）
- [ ] 配置文件审查（YAML、JSON、INI）
- [ ] TLS/SSL 配置评估
- [ ] 密钥管理实践审查
- [ ] 依赖项漏洞检查
- [ ] 已部署基础设施扫描

## 已批准算法

| 用途 | 已批准 | 已弃用 |
|---------|----------|-----------|
| 哈希（完整性） | SHA-256、SHA-3 | MD5、SHA-1 |
| 密码哈希 | Argon2id、bcrypt、scrypt | MD5、SHA-1、明文 SHA-256 |
| 对称加密 | AES-256-GCM、ChaCha20-Poly1305 | DES、3DES、RC4、Blowfish |
| 非对称加密 | RSA-OAEP（3072+）、ECIES | RSA-PKCS1v15 |
| 数字签名 | Ed25519、RSA-PSS（3072+）、ECDSA（P-256+） | RSA-PKCS1v15 |
| 密钥交换 | X25519、ECDH（P-256+）、DH（3072+） | DH（1024） |
| TLS | TLS 1.2（已批准密码套件）、TLS 1.3 | SSLv3、TLS 1.0、TLS 1.1 |

## 发现模板

```
### 发现 F-001：[标题]

**严重程度**: CRITICAL / HIGH / MEDIUM / LOW
**类别**: [Category]
**CWE**: [CWE-XXX]
**文件**: [file_path:line_number]

**描述**:
[漏洞描述]

**代码**:
[代码片段]

**修复措施**:
[修复步骤]

**参考资料**:
- [NIST/OWASP 参考链接]
```

## 修复优先级

1. 严重：硬编码密钥、加密算法已损坏（立即修复）
2. 高危：弱算法、不安全模式（在当前迭代内修复）
3. 中危：参数不够优化、已弃用协议（下次发布前修复）
4. 低危：信息性提示、最佳实践改进（纳入待办列表）
