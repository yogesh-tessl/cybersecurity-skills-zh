# 标准与参考 - 使用 AppLocker 实现应用程序白名单

## 主要标准

### NIST SP 800-167 - 应用程序白名单指南
- **发布方**：NIST
- **URL**：https://csrc.nist.gov/publications/detail/sp/800-167/final
- **范围**：关于应用程序白名单规划、实施和维护的综合指导
- **重点章节**：技术概述、规划流程、策略创建、维护操作

### ACSC 基本八项 - 应用程序控制
- **发布方**：澳大利亚网络安全中心
- **URL**：https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/essential-eight
- **范围**：应用程序控制是基本八项中的第 1 项缓解策略
- **成熟度级别**：L1（阻止用户配置文件中的可执行文件）、L2（阻止所有用户可写路径）、L3（Microsoft 推荐阻止规则 + WDAC）

### CIS 控制 2 - 软件清单与控制
- **发布方**：互联网安全中心
- **相关性**：CIS Controls v8 控制 2 要求对授权应用程序实施软件允许列表

## 合规映射

| 框架 | 要求 | AppLocker 覆盖范围 |
|-----------|------------|-------------------|
| PCI DSS 4.0 | 6.4.3 - 限制主动内容 | AppLocker 脚本规则阻止未授权脚本 |
| NIST 800-53 | CM-7 - 最小功能性 | AppLocker 强制执行最少必要软件 |
| NIST 800-53 | CM-11 - 用户安装软件 | AppLocker 阻止未授权软件安装 |
| NIST 800-171 | 3.4.8 - 应用程序白名单 | 应用程序控制的直接要求 |
| ISO 27001 | A.12.5.1 - 在运营系统上安装软件 | AppLocker 限制安装能力 |
| HIPAA | 164.312(a)(1) - 访问控制 | 限制可执行文件访问至授权应用程序 |

## Microsoft 文档

- **AppLocker 概述**：https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview
- **AppLocker 策略设计指南**：https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-policies-design-guide
- **WDAC 与 AppLocker 功能对比**：AppLocker 和 WDAC 之间的功能比较
- **Microsoft 推荐阻止规则**：https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/applications-that-can-bypass-appcontrol

## 补充参考

- **LOLBAS 项目**：https://lolbas-project.github.io/ - 用于创建拒绝规则的离地攻击二进制文件参考
- **AaronLocker（GitHub）**：用于生成健壮 AppLocker 策略的开源工具包
- **UltimateAppLockerByPassList**：针对防御意识的 AppLocker 绕过技术安全研究
