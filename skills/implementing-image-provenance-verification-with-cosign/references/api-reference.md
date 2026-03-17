# API 参考：使用 Cosign 实施镜像来源验证

## Cosign CLI 命令

```bash
# 签名镜像（使用 OIDC 无密钥方式）
cosign sign --yes IMAGE_REF

# 使用密钥签名
cosign sign --key cosign.key IMAGE_REF

# 验证（无密钥）
cosign verify --certificate-identity USER --certificate-oidc-issuer ISSUER IMAGE_REF

# 使用密钥验证
cosign verify --key cosign.pub IMAGE_REF

# 附加证明
cosign attest --predicate sbom.json --type spdxjson IMAGE_REF

# 验证证明
cosign verify-attestation --type spdxjson IMAGE_REF

# 获取签名位置
cosign triangulate IMAGE_REF
```

## Sigstore 组件

| 组件 | 用途 |
|-----------|---------|
| Cosign | 签名和验证镜像 |
| Fulcio | 短期证书颁发机构 |
| Rekor | 透明日志 |
| policy-controller | Kubernetes 准入控制 |

## 证明类型

| 类型 | 断言 | 使用场景 |
|------|-----------|----------|
| `custom` | 自定义 JSON | 通用场景 |
| `spdxjson` | SPDX SBOM | 软件物料清单 |
| `cyclonedxjson` | CycloneDX SBOM | 备选 SBOM 格式 |
| `slsaprovenance` | SLSA 来源 | 构建来源 |
| `vuln` | 漏洞扫描 | 扫描结果 |

## Kyverno 策略（Kubernetes 准入）

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-images
spec:
  validationFailureAction: Enforce
  rules:
    - name: verify-cosign
      match:
        any:
          - resources: { kinds: [Pod] }
      verifyImages:
        - imageReferences: ["ghcr.io/org/*"]
          attestors:
            - entries:
                - keyless:
                    subject: "*@org.com"
                    issuer: "https://token.actions.githubusercontent.com"
```

### 参考资料

- Sigstore：https://sigstore.dev/
- Cosign 文档：https://docs.sigstore.dev/cosign/signing/overview/
- SLSA 框架：https://slsa.dev/
- Kyverno 镜像验证：https://kyverno.io/docs/writing-policies/verify-images/
