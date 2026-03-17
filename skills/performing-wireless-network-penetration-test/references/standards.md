# 标准 — 无线网络渗透测试（Wireless Network Penetration Testing）

## 标准
- IEEE 802.11：无线局域网标准
- WPA3（Wi-Fi 保护访问 3，WiFi Protected Access 3）：使用 SAE 的最新安全协议
- NIST SP 800-153：无线局域网安全指南（Guidelines for Securing Wireless Local Area Networks）
- PCI DSS v4.0 要求 11.2：无线接入点检测

## 无线加密协议对比
| 协议 | 密钥管理 | 可破解性 | 备注 |
|----------|---------------|-----------|-------|
| WEP | 静态 IV | 极易破解 | 已废弃，切勿使用 |
| WPA-TKIP | PSK/企业级 | 可能 | 旧版，应避免 |
| WPA2-PSK | PBKDF2/CCMP | 字典攻击 | 需要强密码短语 |
| WPA2-Enterprise | 802.1X/RADIUS | 证书攻击 | 推荐配合证书固定使用 |
| WPA3-SAE | Dragonfly 握手 | 抗性较强 | 当前最佳选择 |

## 工具
| 工具 | 用途 |
|------|---------|
| Aircrack-ng | 完整无线测试套件 |
| Kismet | 无线入侵检测系统与扫描器 |
| Bettercap | 网络攻击框架 |
| Wifite | 自动化 WiFi 攻击工具 |
| hcxdumptool | PMKID 捕获 |
| Reaver | WPS PIN 暴力破解 |
