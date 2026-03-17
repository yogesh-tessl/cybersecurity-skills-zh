# 标准与参考 - 使用 CrowdStrike 部署 EDR 代理

## 主要标准

### MITRE ATT&CK 企业框架
- **发布机构**：MITRE Corporation
- **URL**：https://attack.mitre.org/
- **关联性**：CrowdStrike Falcon 将检测映射到 ATT&CK 技术；理解 ATT&CK 对于调优检测策略至关重要
- **EDR 关键战术**：初始访问、执行、持久化、权限提升、防御规避、横向移动

### NIST SP 800-83 Rev 1 - 恶意软件事件预防和处理指南
- **发布机构**：NIST
- **关联性**：定义包括 EDR 部署和恶意软件防护控制在内的端点保护架构

### CIS Control 10 - 恶意软件防御
- **发布机构**：互联网安全中心（Center for Internet Security）
- **关联性**：CIS Controls v8 Control 10 要求部署带集中管理和自动更新的反恶意软件

## CrowdStrike 专项参考

### CrowdStrike Falcon 部署指南
- **范围**：Windows、macOS、Linux 传感器的官方部署程序
- **关键章节**：静默安装参数、代理配置、传感器分组标签
- **访问方式**：Falcon Console → Support → Documentation

### CrowdStrike Falcon API 文档
- **URL**：https://falcon.crowdstrike.com/documentation/
- **范围**：OAuth2 认证、主机管理、检测管理、RTR API
- **关键端点**：/devices/queries/devices/v1、/detects/queries/detects/v1

### Falcon SIEM 集成指南
- **范围**：通过 SIEM Connector、FDR 和直接 API 进行事件流传输
- **支持的 SIEM**：Splunk、Elastic、Microsoft Sentinel、IBM QRadar、ArcSight

## 合规映射

| 框架 | 要求 | CrowdStrike 覆盖 |
|-----------|------------|---------------------|
| PCI DSS 4.0 | 5.2 - 系统上的反恶意软件 | Falcon 传感器覆盖所有范围内端点 |
| HIPAA | 164.308(a)(5)(ii)(B) - 恶意软件防护 | Falcon 防御 + 检测 |
| SOC 2 | CC6.8 - 恶意软件预防 | 带防御策略的 Falcon 传感器 |
| NIST 800-171 | 3.14.2 - 恶意代码防护 | Falcon ML + 行为检测 |
| ISO 27001 | A.12.2.1 - 恶意软件控制 | 带自动响应的 Falcon 传感器 |

## 行业基准

- **MITRE Engenuity ATT&CK 评估**：CrowdStrike Falcon 在企业评估中定期获得高检测分数
- **Gartner 端点保护魔力象限**：CrowdStrike 定位为领导者（Leader）
- **Forrester 端点检测与响应浪潮报告**：CrowdStrike 评级为强表现者/领导者
