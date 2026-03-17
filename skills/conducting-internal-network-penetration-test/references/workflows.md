# 工作流程 — 内部网络渗透测试

## 攻击流程

```
网络访问（以太网/VPN）
    │
    ├── 网络发现（Nmap、ARP 扫描）
    │
    ├── 凭证捕获（Responder、mitm6）
    │       │
    │       └── 哈希破解（Hashcat）
    │
    ├── AD 枚举（BloodHound、LDAP）
    │       │
    │       ├── Kerberoasting
    │       ├── AS-REP Roasting
    │       └── GPP 密码提取
    │
    ├── 横向移动（PsExec、WMI、WinRM）
    │       │
    │       └── 凭证收集（Mimikatz、LSASS 转储）
    │
    ├── 权限提升
    │       │
    │       ├── 本地（未加引号的路径、令牌模拟）
    │       └── 域级（DCSync、Golden Ticket、ADCS）
    │
    └── 影响证明
            ├── 敏感数据访问
            ├── 域控制权证明
            └── 攻击路径文档
```

## 证据采集工作流程

```
evidence/
├── credentials/
│   ├── responder_captures/
│   ├── cracked_hashes/
│   └── dumped_creds/
├── screenshots/
├── bloodhound/
│   └── domain_data.json
├── scan_results/
│   ├── nmap/
│   └── shares/
└── attack_paths/
    └── path_documentation.md
```
