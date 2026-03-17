# 勒索软件（Ransomware）前兆网络检测部署模板

## 网络传感器位置

| 传感器位置 | TAP/SPAN | 传感器类型 | 监控协议 |
|----------------|----------|-------------|---------------------|
| 互联网边界 | | Zeek + Suricata | 所有出站流量 |
| DC 网段 | | Zeek | Kerberos、LDAP、SMB、DNS |
| 服务器 VLAN | | Zeek + Suricata | SMB、RDP、WMI、WinRM |
| 工作站 VLAN | | Zeek | SMB、HTTP/S、DNS |

## 已部署检测规则

| 规则 ID | 类别 | 描述 | 严重性 | 状态 |
|---------|----------|-------------|----------|--------|
| | C2 信标（Beaconing） | | | |
| | 凭据收割 | | | |
| | 内部扫描 | | | |
| | 横向移动（Lateral Movement） | | | |

## 威胁情报（Threat Intelligence）订阅源

| 订阅源 | 来源 | 更新频率 | IOC 类型 |
|------|--------|-----------------|-----------|
| Feodo Tracker | abuse.ch | 每小时 | IP（C2） |
| ThreatFox | abuse.ch | 每小时 | IP、域名、哈希 |
| ET Open Rules | Proofpoint | 每日 | Suricata 签名 |
| CISA KEV | CISA | 发布即更新 | CVE |

## 告警分诊（Triage）SLA

| 类别 | 优先级 | 分诊 SLA | 升级路径 |
|----------|----------|-----------|-----------------|
| 确认 C2 | 严重（CRITICAL） | 15 分钟 | SOC -> IR 团队 -> CISO |
| 凭据收割 | 严重（CRITICAL） | 15 分钟 | SOC -> IR 团队 |
| 内部扫描 | 高（HIGH） | 30 分钟 | SOC -> IR 团队 |
| 管理共享枚举 | 高（HIGH） | 30 分钟 | SOC -> IR 团队 |
| RDP 异常 | 中（MEDIUM） | 1 小时 | SOC Tier 2 |
| DNS 异常 | 低（LOW） | 4 小时 | SOC Tier 1 |

## 检测调优日志

| 日期 | 规则 | 变更 | 原因 | 变更前 FP 率 | 变更后 FP 率 |
|------|------|--------|--------|----------------|---------------|
| | | | | | |
