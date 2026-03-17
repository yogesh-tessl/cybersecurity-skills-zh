# 标准与参考资料 - 使用 CIS Benchmark 加固 Windows 终端

## 主要标准

### CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0
- **发布机构**：互联网安全中心（CIS）
- **URL**: https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- **范围**：400 多项安全配置建议，分为 19 个章节
- **配置文件**：Level 1（企业版）、Level 2（高安全版）、BitLocker（BL）、新一代 Windows 安全（NG）

### CIS Microsoft Windows Server 2022 Benchmark v3.0.0
- **发布机构**：CIS
- **URL**: https://www.cisecurity.org/benchmark/microsoft_windows_server
- **范围**：针对成员服务器和域控制器角色的服务器专用建议
- **配置文件**：Level 1（MS/DC）、Level 2（MS/DC）

### NIST SP 800-123 - 通用服务器安全指南
- **发布机构**：NIST
- **关联性**：CIS Benchmark 将其付诸实践的基础服务器加固指南
- **关键章节**：操作系统加固、用户账户管理、资源访问控制

## 合规映射

### PCI DSS v4.0 映射
| PCI DSS 要求 | CIS Benchmark 章节 |
|---------------------|----------------------|
| 2.2 - 制定配置标准 | CIS Benchmark 全部范围 |
| 5.2 - 反恶意软件机制 | 第 18.10 节（Windows Defender） |
| 8.3 - 强认证 | 第 1.1 节（密码策略） |
| 10.2 - 审计跟踪实施 | 第 17 节（高级审计策略） |

### NIST 800-53 Rev 5 映射
| NIST 控制项 | CIS Benchmark 章节 |
|-------------|----------------------|
| CM-6 配置设置 | CIS Benchmark 全部范围 |
| AC-2 账户管理 | 第 1 节（账户策略） |
| AU-2 审计事件 | 第 17 节（高级审计策略） |
| SC-7 边界保护 | 第 9 节（Windows 防火墙） |

### HIPAA 安全规则映射
| HIPAA 要求 | CIS Benchmark 章节 |
|------------------|----------------------|
| 164.312(a)(1) 访问控制 | 第 2.3 节（安全选项） |
| 164.312(b) 审计控制 | 第 17 节（高级审计策略） |
| 164.312(a)(2)(iv) 加密 | BitLocker 配置文件 |
| 164.312(c)(1) 完整性 | 第 18.9 节（Windows Defender） |

## 辅助参考资料

- **Microsoft 安全基线**: https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines
- **CIS Controls v8**：映射至实施组（IG）1、2 和 3，便于优先级实施
- **STIGs（国防部）**：DISA 安全技术实施指南，提供与 CIS Benchmark 重叠但针对政府系统更为严格的基准
- **ACSC Essential Eight**：澳大利亚网络安全中心加固框架，与 CIS Benchmark 类别存在重叠
