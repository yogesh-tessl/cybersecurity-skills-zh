# 标准与参考资料：BloodHound AD 分析

## MITRE ATT&CK 技术

### 发现（TA0007）
- **T1087.002** - 账户发现：域账户
- **T1069.001** - 权限组发现：本地组
- **T1069.002** - 权限组发现：域组
- **T1018** - 远程系统发现
- **T1482** - 域信任发现
- **T1615** - 组策略发现
- **T1016** - 系统网络配置发现
- **T1049** - 系统网络连接发现
- **T1033** - 系统所有者/用户发现

### 横向移动（TA0008）- BloodHound 识别的攻击路径
- **T1550.002** - 使用替代认证材料：哈希传递
- **T1550.003** - 使用替代认证材料：票据传递
- **T1021.002** - 远程服务：SMB/Windows 管理共享
- **T1021.001** - 远程服务：远程桌面协议
- **T1021.006** - 远程服务：Windows 远程管理

### 凭据访问（TA0006）- BloodHound 支持的攻击
- **T1558.003** - 窃取或伪造 Kerberos 票据：Kerberoasting
- **T1558.004** - 窃取或伪造 Kerberos 票据：AS-REP Roasting
- **T1003.006** - OS 凭据转储：DCSync
- **T1558.001** - 窃取或伪造 Kerberos 票据：黄金票据

### 权限提升（TA0004）
- **T1484.001** - 域策略修改：组策略修改
- **T1078.002** - 有效账户：域账户
- **T1134** - 访问令牌操控

## BloodHound 软件条目
- **MITRE ATT&CK ID**：S0521
- **类型**：工具
- **平台**：Windows、Azure AD
- **关联组**：FIN7、APT29、Wizard Spider

## NIST 参考
- **NIST SP 800-53 Rev. 5** - AC-6：最小权限
- **NIST SP 800-53 Rev. 5** - AC-2：账户管理
- **NIST SP 800-53 Rev. 5** - IA-5：认证器管理
- **NIST SP 800-171** - 3.1.5：最小权限

## CIS 基准
- **CIS Microsoft Windows Server 2022** - 第 2.3.10 节：网络访问
- **CIS Active Directory Benchmark** - 第 1 节：账户策略
- **CIS Controls v8** - 控制项 6：访问控制管理
- **CIS Controls v8** - 控制项 5：账户管理

## Active Directory 安全加固标准
- Microsoft Active Directory 管理的层级模型
- Microsoft 特权访问工作站（PAW）架构
- ANSSI Active Directory 安全加固指南
- ASD 澳大利亚 8 项基本要素：限制管理员权限
