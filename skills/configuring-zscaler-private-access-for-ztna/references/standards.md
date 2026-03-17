# Zscaler Private Access ZTNA - 标准与参考

## NIST SP 800-207：零信任架构
- **第 2.1 节**：零信任原则 - ZPA 通过每会话应用访问实现"永不信任，始终验证"
- **第 3.1 节**：策略引擎/策略管理员 - 映射到 ZPA 访问策略引擎
- **第 3.3 节**：代理/网关模型 - 映射到 Zscaler Client Connector + App Connector 架构
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-207/final

## CISA 零信任成熟度模型 v2.0
- **网络支柱**：应用微分段 - ZPA 应用分段消除了网络级访问
- **身份支柱**：持续验证 - ZPA 对每个会话评估身份和姿态
- **URL**：https://www.cisa.gov/zero-trust-maturity-model

## Zscaler 文档
- **ZPA 管理指南**：https://help.zscaler.com/zpa
- **ZPA 分步配置指南**：https://help.zscaler.com/zpa/step-step-configuration-guide-zpa
- **App Connector 部署**：https://help.zscaler.com/zpa/about-app-connectors
- **访问策略配置**：https://help.zscaler.com/zpa/configuring-access-policies
- **浏览器访问**：https://help.zscaler.com/zpa/about-browser-access
- **日志流服务**：https://help.zscaler.com/zpa/about-log-streaming-service
- **ZPA 参考架构（AWS）**：https://help.zscaler.com/downloads/zpa/reference-architecture

## NIST SP 800-63-3：数字身份指南
- **第 4-6 节**：与 ZPA IdP 集成相关的身份保证级别
- **URL**：https://pages.nist.gov/800-63-3/

## SOX 合规（萨班斯-奥克斯利法案）
- **第 302/404 节**：财务系统访问控制 - ZPA 提供可审计的每应用访问
- 应用级访问日志满足审计跟踪要求

## Gartner ZTNA 市场指南
- ZPA 被分类为具有服务发起架构的基于代理的 ZTNA
- 参考：Gartner 零信任网络访问市场指南（2024）
