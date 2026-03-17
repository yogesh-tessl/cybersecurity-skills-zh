# Google Cloud IAP - 标准与参考

## NIST SP 800-207：零信任架构
- **第 3.1 节**：策略引擎（Policy Engine）- IAP 对每个请求评估身份和上下文
- **第 3.2 节**：信任算法（Trust Algorithm）- 访问级别（Access Levels）计算信任评分
- **第 4.2 节**：SDP 网关模型 - IAP 充当应用层网关
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-207/final

## CISA 零信任成熟度模型 v2.0
- **身份支柱**：通过 IAP 进行每次请求身份验证
- **应用支柱**：应用级访问控制
- **URL**：https://www.cisa.gov/zero-trust-maturity-model

## Google Cloud 文档
- **IAP 概述**：https://cloud.google.com/iap/docs/concepts-overview
- **为 Compute Engine 启用 IAP**：https://cloud.google.com/iap/docs/enabling-compute-howto
- **为 App Engine 启用 IAP**：https://cloud.google.com/iap/docs/app-engine-quickstart
- **为 Cloud Run 启用 IAP**：https://cloud.google.com/iap/docs/enabling-cloud-run
- **IAP TCP 转发**：https://cloud.google.com/iap/docs/using-tcp-forwarding
- **上下文感知访问（Context-Aware Access）**：https://cloud.google.com/iap/docs/cloud-iap-context-aware-access-howto
- **管理访问**：https://cloud.google.com/iap/docs/managing-access
- **访问上下文管理器**：https://cloud.google.com/access-context-manager/docs
- **程序化认证**：https://cloud.google.com/iap/docs/authentication-howto

## Google BeyondCorp 论文
- **BeyondCorp：企业安全的新方法**（2014）：https://research.google/pubs/pub43231/
- **BeyondCorp：访问代理**（2017）：https://research.google/pubs/pub45728/

## FedRAMP
- Google Cloud IAP 在 FedRAMP High 边界内运行
- **URL**：https://cloud.google.com/security/compliance/fedramp
