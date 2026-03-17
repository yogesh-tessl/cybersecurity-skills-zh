# 标准参考：AWS Verified Access ZTNA

## AWS Verified Access 标准

### Cedar 策略语言
- 由 AWS 开发，用于细粒度访问控制
- 支持带条件的允许（permit）和拒绝（forbid）策略
- 评估上下文属性（身份、设备姿态、请求元数据）
- 开源规范：cedarpolicy.com

### AWS 架构完善框架 - 安全支柱
- SEC03-BP01：定义访问要求
- SEC03-BP02：授予最小权限（Least Privilege）访问
- SEC03-BP05：为组织定义权限护栏
- SEC05-BP03：自动化网络保护

## 零信任标准

### NIST SP 800-207
- Verified Access 实现增强的身份治理（第 3.1 节）
- 每次请求的策略评估符合持续验证要求
- 设备姿态评估满足设备信任要求
- 与身份提供商（IdP）集成满足身份支柱要求

### CISA 零信任成熟度模型
- 身份支柱：支持 MFA 的 IdP 的 OIDC 集成
- 设备支柱：CrowdStrike/Jamf 设备姿态评估
- 网络支柱：无 VPN 访问消除隐式网络信任
- 应用支柱：每应用访问策略

## 合规映射

### SOC 2
- CC6.1：通过 Cedar 策略实现逻辑访问安全
- CC6.2：通过信任提供商进行身份验证
- CC6.3：通过组策略实现基于角色的访问
- CC7.2：通过访问日志进行系统监控

### FedRAMP
- AC-2：通过身份提供商集成进行账户管理
- AC-3：通过 Cedar 策略执行访问
- AC-6：通过每应用策略实现最小权限
- AU-2：通过 CloudWatch 日志记录可审计事件
- SC-7：通过 Verified Access 端点实现边界保护
