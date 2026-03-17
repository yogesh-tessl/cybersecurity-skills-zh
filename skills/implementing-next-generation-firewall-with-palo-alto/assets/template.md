# Palo Alto NGFW（下一代防火墙）部署模板

## 部署前检查清单

- [ ] 网络拓扑已记录，包含区域边界
- [ ] 所有接口的 IP 寻址方案已确定
- [ ] HA 对硬件一致（同型号、同许可证）
- [ ] 管理网络访问已配置
- [ ] DNS 和 NTP 服务器可访问
- [ ] User-ID 代理的 Active Directory 凭据已就位
- [ ] SSL 正向代理的内部 CA 证书已生成
- [ ] 许可证密钥已激活（威胁防护、URL 过滤、WildFire）
- [ ] Syslog/SIEM 端点已配置且可达
- [ ] 变更管理工单已批准

## 区域定义模板

| 区域名称 | 接口 | 信任级别 | 描述 |
|-----------|-----------|-------------|-------------|
| Trust | eth1/1 | 高 | 企业局域网 |
| Untrust | eth1/2 | 无 | 互联网 |
| DMZ | eth1/3 | 中 | 对外服务器 |
| Guest | eth1/4 | 低 | 访客无线网络 |
| DC | eth1/5 | 高 | 数据中心服务器 |

## 安全配置文件组模板

```
组：Standard-Security-Profiles
├── 反病毒：default
├── 反间谍软件：strict（已启用 sinkhole）
├── 漏洞防护：strict
├── URL 过滤：corporate-policy
├── 文件阻止：block-dangerous-types
└── WildFire：forward-all-files
```

## 安全策略模板

| # | 名称 | 源区域 | 目标区域 | 源 | 目标 | 应用 | 操作 | 配置文件 |
|---|------|------|----|--------|-------------|-------------|--------|---------|
| 1 | Allow-DNS | Trust | Untrust | 任意 | DNS 服务器 | dns | 允许 | Standard |
| 2 | Allow-Web | Trust | Untrust | 任意 | 任意 | web-browsing,ssl | 允许 | Standard |
| 3 | Allow-Business | Trust | Untrust | 任意 | 任意 | office365,salesforce | 允许 | Standard |
| 4 | Block-HighRisk | 任意 | 任意 | 任意 | 任意 | bittorrent,tor | 拒绝 | N/A |
| 5 | DMZ-Inbound | Untrust | DMZ | 任意 | Web 服务器 | web-browsing,ssl | 允许 | Standard |
| 6 | Deny-All | 任意 | 任意 | 任意 | 任意 | 任意 | 拒绝 | N/A |

## 部署后验证

- [ ] 所有区域显示正确的接口分配
- [ ] 流量日志显示 App-ID 分类正常工作
- [ ] 威胁防护阻止 EICAR 测试文件
- [ ] URL 过滤阻止测试恶意软件 URL
- [ ] SSL 解密证书受终端信任
- [ ] User-ID 正确映射活跃用户
- [ ] HA 故障切换测试成功
- [ ] SIEM 正在接收转发日志
- [ ] 区域防护配置文件已应用于所有区域
- [ ] 策略中无被遮蔽或未使用的规则
