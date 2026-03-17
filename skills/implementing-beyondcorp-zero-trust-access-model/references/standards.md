# BeyondCorp 零信任标准与参考

## NIST SP 800-207：零信任架构
- **第 2 节**：零信任原则 - 定义 BeyondCorp 实施的核心原则
- **第 3.1 节**：策略引擎（PE）和策略管理员（PA）- 映射至 IAP 和 Access Context Manager
- **第 3.2 节**：信任算法 - 对应访问级别评估
- **第 4.1 节**：设备代理/网关部署 - 匹配 BeyondCorp 连接器模型
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-207/final

## CISA 零信任成熟度模型 v2.0（2023 年 4 月）
- **身份支柱**：MFA 强制执行、持续验证 - 映射至 IAP 重新认证
- **设备支柱**：设备健康监控、合规性强制执行 - 映射至 Endpoint Verification
- **网络支柱**：微分段、加密流量 - 映射至 IAP 隧道加密
- **应用支柱**：应用访问授权 - 映射至每服务 IAP 策略
- **数据支柱**：数据访问治理、DLP - 映射至 Chrome Enterprise Premium DLP
- **URL**：https://www.cisa.gov/zero-trust-maturity-model

## Google BeyondCorp 论文
- **BeyondCorp：企业安全的新方法**（2014 年）
  - 描述消除特权内网的原始 BeyondCorp 架构
  - URL：https://research.google/pubs/pub43231/
- **BeyondCorp：从设计到 Google 部署**（2016 年）
  - 详细介绍从 VPN 迁移至 BeyondCorp 的策略
  - URL：https://research.google/pubs/pub44860/
- **BeyondCorp：访问代理**（2017 年）
  - 描述成为 IAP 的访问代理组件
  - URL：https://research.google/pubs/pub45728/
- **迁移至 BeyondCorp**（2018 年）
  - 涵盖分阶段迁移方法和经验教训
  - URL：https://research.google/pubs/pub46134/

## Google Cloud IAP 文档
- **IAP 概述**：https://cloud.google.com/iap/docs/concepts-overview
- **Compute Engine 的 IAP**：https://cloud.google.com/iap/docs/enabling-compute-howto
- **App Engine 的 IAP**：https://cloud.google.com/iap/docs/app-engine-quickstart
- **Access Context Manager**：https://cloud.google.com/access-context-manager/docs
- **Endpoint Verification**：https://cloud.google.com/endpoint-verification/docs
- **BeyondCorp Enterprise**：https://cloud.google.com/beyondcorp-enterprise/docs

## NIST SP 800-63-3：数字身份指南
- **第 4 节**：定义与访问级别设计相关的身份保障级别（IAL1-3）
- **URL**：https://pages.nist.gov/800-63-3/

## DoD 零信任参考架构 v2.0
- **第 3.4 节**：身份、凭据和访问管理支柱
- **第 3.5 节**：设备支柱 - 终端合规性要求
- **URL**：https://dodcio.defense.gov/Portals/0/Documents/Library/ZTRAv2.0.pdf
