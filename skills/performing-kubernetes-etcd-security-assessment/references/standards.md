# 标准 — etcd 安全评估（etcd Security Assessment）

## CIS Kubernetes Benchmark v1.9 — 第 2 节：etcd
- 2.1：确保已设置 cert-file 和 key-file 参数
- 2.2：确保 client-cert-auth 参数设置为 true
- 2.3：确保 auto-tls 参数未设置为 true
- 2.4：确保已设置 peer-cert-file 和 peer-key-file 参数
- 2.5：确保 peer-client-cert-auth 参数设置为 true
- 2.6：确保 peer-auto-tls 参数未设置为 true
- 2.7：确保 etcd 使用唯一的证书颁发机构（Certificate Authority）

## NIST SP 800-190
- 第 3.4.4 节：数据存储加密要求
- 第 4.4.2 节：编排器的密钥管理（Secrets management for orchestrators）

## 合规映射
| 控制项 | PCI DSS | SOC 2 | HIPAA |
|---------|---------|-------|-------|
| 静态加密（Encryption at rest） | 3.4 | CC6.1 | 164.312(a)(2)(iv) |
| TLS 传输 | 4.1 | CC6.7 | 164.312(e)(1) |
| 访问控制 | 7.1 | CC6.3 | 164.312(a)(1) |
| 备份加密（Backup encryption） | 3.4 | CC6.1 | 164.310(d)(2)(iv) |
