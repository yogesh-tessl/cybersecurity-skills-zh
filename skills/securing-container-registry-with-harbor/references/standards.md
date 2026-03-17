# 标准参考 — 使用 Harbor 加固容器镜像仓库（Harbor Container Registry Security）

## NIST SP 800-190 — 容器安全
- 使用启用 TLS 的私有镜像仓库
- 在部署前扫描所有镜像的漏洞
- 对镜像进行签名并验证签名
- 对镜像仓库访问实施 RBAC
- 启用审计日志

## CIS Docker Benchmark
- 2.5：确保未使用不安全的镜像仓库
- 4.2：确保容器使用可信的基础镜像
- 4.4：确保已对镜像进行漏洞扫描
- 4.5：确保已启用 Docker 内容信任

## Harbor 安全功能
| 功能 | 用途 |
|---------|---------|
| Trivy 扫描器 | 镜像中的漏洞检测 |
| 内容信任（Content Trust） | 使用 Notary/Cosign 进行镜像签名 |
| RBAC | 基于角色的项目访问控制 |
| 漏洞防护 | 阻止部署存在漏洞的镜像 |
| 不可变标签（Immutable Tags） | 防止标签覆盖 |
| 审计日志 | 跟踪所有镜像仓库操作 |
| 复制（Replication） | 安全的跨镜像仓库复制 |
| 保留策略 | 自动清理旧镜像 |
| 机器人账户（Robot Accounts） | 服务间认证 |
| OIDC/LDAP | 企业身份集成 |
