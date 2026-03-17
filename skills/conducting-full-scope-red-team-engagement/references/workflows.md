# 工作流程：全范围红队（Red Team）交战

## 交战生命周期工作流程

```
┌─────────────────────────────────────────────────────────────────┐
│                    红队交战生命周期                                │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  1. 范围界定与规划                                               │
│     ├── 定义交战规则（Rules of Engagement, RoE）                 │
│     ├── 识别需要模拟的威胁行为者                                 │
│     ├── 定义目标和成功标准                                       │
│     ├── 建立通信渠道和紧急停止机制                               │
│     └── 法律授权与签字确认                                       │
│                                                                  │
│  2. 侦察（Reconnaissance）（2-4 周）                             │
│     ├── 被动 OSINT 收集                                          │
│     │   ├── DNS 枚举（Amass、subfinder）                         │
│     │   ├── 邮件收集（theHarvester）                             │
│     │   ├── 社交媒体分析（LinkedIn、Twitter）                    │
│     │   └── 凭据泄露搜索（DeHashed）                            │
│     ├── 主动扫描（如在范围内）                                   │
│     │   ├── 端口/服务扫描（Nmap）                                │
│     │   ├── Web 应用发现（Aquatone）                             │
│     │   └── 漏洞扫描（Nuclei）                                   │
│     └── 目标优先级矩阵                                           │
│                                                                  │
│  3. 武器化（Weaponization）（1-2 周）                            │
│     ├── 开发自定义载荷                                           │
│     │   ├── Shellcode 生成与加密                                 │
│     │   ├── 加载器开发（C/C++、Rust、Nim）                       │
│     │   └── 沙箱规避技术                                         │
│     ├── 配置 C2 基础设施                                         │
│     │   ├── 部署团队服务器（Havoc/Cobalt Strike）                │
│     │   ├── 设置 HTTPS 重定向器                                  │
│     │   ├── 配置域前置或 CDN                                     │
│     │   └── 测试 Beacon 回调                                     │
│     └── 准备钓鱼基础设施                                         │
│         ├── 注册相似域名                                         │
│         ├── 配置 SPF/DKIM/DMARC                                  │
│         └── 设计邮件模板                                         │
│                                                                  │
│  4. 初始访问（Initial Access）（1-2 周）                          │
│     ├── 执行钓鱼活动（T1566）                                    │
│     ├── 利用外部服务（T1190）                                    │
│     ├── 凭据填充/喷洒（T1110）                                   │
│     ├── 供应链向量（T1195）                                      │
│     └── 物理访问尝试（如在范围内）                               │
│                                                                  │
│  5. 后渗透（Post-Exploitation）（2-4 周）                        │
│     ├── 建立持久化（T1053、T1547）                               │
│     ├── 权限提升（Privilege Escalation）                         │
│     │   ├── 本地提权（T1068、T1548）                             │
│     │   └── 域提权（Kerberoasting、DCSync）                      │
│     ├── 凭据收集（Credential Harvesting）                        │
│     │   ├── LSASS 转储（T1003.001）                              │
│     │   ├── SAM 数据库（T1003.002）                              │
│     │   └── Kerberos 票据（T1558）                               │
│     ├── 横向移动（Lateral Movement）                             │
│     │   ├── SMB（T1021.002）                                     │
│     │   ├── WMI（T1047）                                         │
│     │   ├── WinRM（T1021.006）                                   │
│     │   └── RDP（T1021.001）                                     │
│     └── 目标追求                                                  │
│         ├── 关键资产识别                                         │
│         ├── 数据暂存（T1074）                                    │
│         └── 数据外泄演示（T1041）                                │
│                                                                  │
│  6. 报告与汇报（1-2 周）                                         │
│     ├── 包含时间线的攻击叙述                                     │
│     ├── MITRE ATT&CK 热力图                                     │
│     ├── 检测差距分析                                             │
│     ├── 修复建议                                                  │
│     ├── 高管汇报演示                                             │
│     └── 紫队（Purple Team）后续演练                              │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

## 决策树：初始访问向量选择

```
开始：选择初始访问向量
│
├── 钓鱼在范围内？
│   ├── 是 → 针对高价值员工
│   │         ├── C 级高管 → CEO 诈骗 / 鲸鱼钓鱼
│   │         ├── IT 人员 → 凭据收集
│   │         └── 人事/财务 → 恶意附件
│   └── 否 → 转向外部攻击面
│
├── 发现外部服务？
│   ├── VPN → 检查 CVE（Fortinet、Pulse Secure、Citrix）
│   ├── Exchange → ProxyShell/ProxyLogon
│   ├── Web 应用 → OWASP Top 10、文件上传、RCE
│   └── RDP → 暴力破解 / 凭据填充
│
└── 物理访问在范围内？
    ├── 门禁卡克隆（Proxmark3）
    ├── 跟随进入（Tailgating）
    └── 恶意设备部署（LAN Turtle）
```

## 作战安全（OPSEC）检查清单

1. **基础设施分离（Infrastructure Separation）**：将攻击基础设施与评估基础设施分开
2. **重定向器（Redirectors）**：在 C2 和目标之间使用 HTTPS 重定向器
3. **域名老化（Domain Aging）**：在交战前 30 天以上注册域名
4. **分类（Categorization）**：在使用前对钓鱼域名进行分类（Bluecoat、Fortiguard）
5. **载荷测试（Payload Testing）**：在 VirusTotal 替代品中测试载荷（antiscan.me）
6. **日志轮转（Log Rotation）**：轮转并加密作战日志
7. **清理（Clean-up）**：交战后移除所有植入体和制品
8. **通信（Communication）**：使用加密渠道进行团队协调（Signal、Keybase）

## TTP 执行检查清单

| 阶段 | TTP | 工具 | 状态 |
|---|---|---|---|
| 侦察 | T1593 - 开放网站搜索 | Amass, Recon-ng | [ ] |
| 侦察 | T1589 - 受害者身份信息 | theHarvester, LinkedIn | [ ] |
| 初始访问 | T1566.001 - 鱼叉式钓鱼 | GoPhish, custom | [ ] |
| 执行 | T1059.001 - PowerShell | Custom stager | [ ] |
| 持久化 | T1053.005 - 计划任务 | schtasks.exe | [ ] |
| 权限提升 | T1558.003 - Kerberoasting | Rubeus | [ ] |
| 防御规避 | T1055 - 进程注入 | Custom loader | [ ] |
| 凭据访问 | T1003.001 - LSASS 内存 | Mimikatz/SafetyKatz | [ ] |
| 发现 | T1087.002 - 域账户发现 | BloodHound/SharpHound | [ ] |
| 横向移动 | T1021.002 - SMB/管理共享 | PsExec, wmiexec | [ ] |
| 收集 | T1560 - 归档数据 | 7-Zip, tar | [ ] |
| 数据外泄 | T1041 - 通过 C2 外泄 | Havoc/CS download | [ ] |
