# 工作流程：BloodHound AD 分析

## BloodHound 分析工作流程

```
┌─────────────────────────────────────────────────────────────────┐
│              BLOODHOUND 分析工作流程                              │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  1. 数据采集                                                      │
│     ├── 选择采集器（SharpHound/AzureHound）                      │
│     ├── 选择采集方法                                              │
│     │   ├── All（全面，噪音较大）                                 │
│     │   ├── DCOnly（仅 LDAP，更隐蔽）                            │
│     │   ├── Session（计算机上的用户会话）                         │
│     │   └── ACL（权限关系）                                      │
│     ├── 执行采集                                                  │
│     └── 将 ZIP 传输至分析工作站                                   │
│                                                                  │
│  2. 数据导入                                                      │
│     ├── 启动 BloodHound CE/Neo4j                                 │
│     ├── 上传采集 ZIP 文件                                         │
│     ├── 验证节点数量（用户、计算机、群组）                        │
│     └── 标记已控制主体和高价值目标                               │
│                                                                  │
│  3. 初步分析                                                      │
│     ├── 运行预置分析查询                                          │
│     │   ├── 查找所有域管理员                                      │
│     │   ├── 查找可 Kerberoast 的账户                             │
│     │   ├── 查找可 AS-REP Roast 的账户                           │
│     │   ├── 查找无约束委派                                        │
│     │   └── 查找到达域管理员的最短路径                           │
│     ├── 识别高价值目标                                            │
│     └── 记录初步发现                                              │
│                                                                  │
│  4. 攻击路径识别                                                  │
│     ├── 标记已控制节点                                            │
│     ├── 从已控节点到域管理员的最短路径                           │
│     ├── 分析 ACL 滥用路径                                         │
│     │   ├── GenericAll / GenericWrite                             │
│     │   ├── WriteDACL / WriteOwner                               │
│     │   ├── ForceChangePassword                                  │
│     │   └── AddMember                                            │
│     ├── 分析委派滥用                                              │
│     ├── 分析 GPO 滥用路径                                         │
│     └── 按可行性对攻击路径排优先级                               │
│                                                                  │
│  5. 漏洞利用                                                      │
│     ├── 执行所选攻击路径                                          │
│     ├── Kerberoast 服务账户                                       │
│     ├── 滥用 ACL 错误配置                                        │
│     ├── 利用委派设置                                              │
│     └── 标记新获控的主体                                          │
│                                                                  │
│  6. 报告                                                          │
│     ├── 导出攻击路径截图                                          │
│     ├── 记录攻击链的每个跳跃点                                    │
│     ├── 映射至 MITRE ATT&CK 技术                                 │
│     ├── 为每个发现提供修复建议                                    │
│     └── 生成 AD 加固建议                                         │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## SharpHound 采集方法选择

```
采集方法决策
│
├── 需要全面数据？
│   └── 使用 -c All（采集全部内容）
│       警告：噪音大，会产生 LDAP 和 SMB 流量
│
├── 需要隐蔽性？
│   └── 使用 -c DCOnly（仅通过 LDAP 查询 DC）
│       限制：无会话或本地群组数据
│
├── 需要长时间会话数据？
│   └── 使用 -c Session --loop
│       最适合：查找管理员登录位置
│
├── Azure AD 环境？
│   └── 使用 AzureHound
│       采集：角色、应用注册、服务主体
│
└── 需要最小落地足迹？
    └── 使用 -c Group,ACL
        采集：仅群组成员关系和 ACL 关系
```

## 攻击路径利用决策树

```
BloodHound 显示通往域管理员的路径
│
├── 路径经过可 Kerberoast 的账户？
│   ├── 请求 TGS 票据（Rubeus/GetUserSPNs）
│   ├── 使用 hashcat 破解（-m 13100）
│   └── 使用破解凭据继续路径
│
├── 路径经过 ACL 滥用？
│   ├── 对用户有 GenericAll？→ ForceChangePassword
│   ├── 对群组有 GenericAll？→ 将自己加入群组
│   ├── 有 WriteDACL？→ 授予自己 GenericAll，再滥用
│   ├── 有 WriteOwner？→ 更改所有者，再修改 DACL
│   └── 有 AddMember？→ 将自己加入特权群组
│
├── 路径经过委派？
│   ├── 无约束委派？→ 胁迫 DC 认证 + 捕获 TGT
│   ├── 约束委派？→ S4U2Self + S4U2Proxy 滥用
│   └── RBCD？→ 配置 msDS-AllowedToActOnBehalf
│
├── 路径经过 GPO？
│   ├── 对 GPO 有 GenericWrite？→ 添加计划任务
│   └── 控制 GpLink？→ 将恶意 GPO 链接至 OU
│
└── 路径经过会话？
    ├── 对存有域管理员会话的计算机有管理员权限？
    ├── Dump LSASS 获取域管理员凭据
    └── 或窃取令牌/票据
```

## BloodHound 边类型参考

| 边类型 | 含义 | 滥用方法 |
|---|---|---|
| MemberOf | 群组成员关系 | 继承群组权限 |
| AdminTo | 本地管理员权限 | PsExec、WMI、WinRM |
| HasSession | 用户已登录 | 凭据窃取 |
| GenericAll | 完全控制 | 重置密码、修改对象 |
| GenericWrite | 写属性 | 设置 SPN、修改属性 |
| WriteDacl | 修改权限 | 授予自己完全控制 |
| WriteOwner | 更改所有者 | 接管后再 WriteDacl |
| ForceChangePassword | 重置密码 | 更改用户密码 |
| AddMember | 添加至群组 | 将自己加入特权群组 |
| AllowedToDelegate | 约束委派 | S4U2Proxy 滥用 |
| AllowedToAct | RBCD | 基于资源的约束委派 |
| CanRDP | RDP 访问 | 远程桌面连接 |
| CanPSRemote | WinRM 访问 | PowerShell 远程 |
| ExecuteDCOM | DCOM 执行 | 远程代码执行 |
| GPLink | GPO 链接至 OU | 修改 GPO 以执行代码 |
