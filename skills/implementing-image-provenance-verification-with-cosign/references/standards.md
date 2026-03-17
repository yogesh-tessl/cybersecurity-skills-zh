# 标准与参考 - 使用 Cosign 进行镜像来源验证

## SLSA 框架（软件制品供应链级别）
- 级别 1：构建流程文档化
- 级别 2：受版本控制的源代码 + 签名来源证明
- 级别 3：加固构建平台、不可伪造的来源证明
- 级别 4：双方审查、可确定性可复现构建

## NIST SP 800-190
- 第 4.1 节：镜像漏洞 - 部署前验证镜像完整性
- 第 5.1 节：镜像安全 - 密码学签名和验证

## 第 14028 号行政令（改善国家网络安全）
- 第 4(e) 节：软件供应链的 SBOM 要求
- 第 4(g) 节：软件供应链安全指南

## Sigstore 组件

| 组件 | 用途 | URL |
|-----------|---------|-----|
| Cosign | 容器签名/验证 | https://github.com/sigstore/cosign |
| Fulcio | 免费代码签名 CA | https://fulcio.sigstore.dev |
| Rekor | 透明日志 | https://rekor.sigstore.dev |
| policy-controller | K8s 准入强制执行 | https://github.com/sigstore/policy-controller |

## 合规映射

### PCI DSS v4.0
- 要求 6.3.2：使用完整性验证安全开发软件

### SOC 2
- CC8.1：具有密码学验证的变更管理

### FedRAMP
- SA-12：供应链保护
- SI-7：软件、固件和信息完整性
