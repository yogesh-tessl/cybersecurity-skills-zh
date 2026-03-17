# 镜像签名策略模板

## 签名要求

| 环境 | 签名要求 | 所需证明 | 强制执行 |
|-------------|-----------------|----------------------|-------------|
| 生产 | 是（无密钥） | SBOM + 漏洞扫描 | 拒绝未签名 |
| 预发布 | 是（无密钥） | SBOM | 警告未签名 |
| 开发 | 可选 | 无 | 仅审计 |

## 受信任身份

| 身份 | OIDC 颁发者 | 镜像仓库 |
|----------|-------------|------------|
| GitHub Actions CI | https://token.actions.githubusercontent.com | ghcr.io/myorg/* |
| Google Cloud Build | https://accounts.google.com | gcr.io/project/* |

## 签名审计镜像清单

| 镜像 | 镜像仓库 | 已签名 | SBOM | 漏洞扫描 | 最后验证时间 |
|-------|----------|--------|------|-----------|---------------|
| | | | | | |

## 密钥管理

| 密钥类型 | 位置 | 轮换 | 所有者 |
|----------|----------|----------|-------|
| 无密钥（OIDC） | Fulcio CA | 临时 | CI/CD |
| 备用密钥对 | AWS KMS | 每年 | 安全团队 |

## 验证命令参考

```bash
# 验证无密钥签名
cosign verify \
  --certificate-identity=IDENTITY \
  --certificate-oidc-issuer=ISSUER \
  IMAGE@DIGEST

# 验证 SBOM 证明
cosign verify-attestation --type cyclonedx \
  --certificate-identity=IDENTITY \
  --certificate-oidc-issuer=ISSUER \
  IMAGE@DIGEST
```
