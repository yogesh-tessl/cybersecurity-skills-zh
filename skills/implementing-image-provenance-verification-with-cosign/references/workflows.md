# 工作流程 - 使用 Cosign 验证镜像来源

## 阶段 1：初始化设置
1. 安装 cosign CLI
2. 选择签名方式：无密钥（keyless，推荐）或基于密钥（key-based）
3. 如选择基于密钥：生成密钥对，将私钥存入 KMS
4. 为无密钥签名配置 CI/CD OIDC 令牌

## 阶段 2：构建流水线集成
1. 构建容器镜像
2. 按摘要（digest）推送到镜像仓库
3. 使用 cosign 签名镜像（无密钥或基于密钥）
4. 使用 syft 生成 SBOM（软件物料清单）
5. 将 SBOM 作为证明（attestation）附加到镜像
6. 将漏洞扫描结果作为证明附加到镜像

## 阶段 3：准入控制（Admission Enforcement）
1. 部署 policy-controller 或 Kyverno
2. 创建 ClusterImagePolicy，要求镜像必须有签名
3. 使用已签名镜像测试（应通过）
4. 使用未签名镜像测试（应被拒绝）
5. 在生产命名空间启用强制执行

## 阶段 4：验证
```bash
# 手动验证
cosign verify --certificate-identity=CI_IDENTITY \
  --certificate-oidc-issuer=ISSUER \
  IMAGE@DIGEST

# 验证 SBOM 证明
cosign verify-attestation --type cyclonedx \
  --certificate-identity=CI_IDENTITY \
  --certificate-oidc-issuer=ISSUER \
  IMAGE@DIGEST
```

## 阶段 5：监控
1. 检查 Rekor 透明日志以获取审计追踪
2. 监控准入控制器拒绝事件
3. 对未签名镜像的部署尝试发出告警
