# 工作流程 — 无线网络渗透测试（Wireless Penetration Test）

## 攻击流程
```
启用监听模式（Monitor Mode）
    │
    ├── 被动侦察（Passive Reconnaissance）
    │   ├── SSID/BSSID 发现
    │   ├── 客户端枚举
    │   └── 信道映射
    │
    ├── WPA2-PSK 攻击
    │   ├── 握手包捕获（去认证 + 捕获）
    │   ├── PMKID 攻击（无客户端）
    │   └── 离线破解（Hashcat/Aircrack）
    │
    ├── WPA2-Enterprise 攻击
    │   ├── 恶意 AP（hostapd-mana）
    │   ├── EAP 凭据捕获
    │   └── MSCHAP 哈希破解
    │
    ├── 恶意双胞胎（Evil Twin）/ 强制门户（Captive Portal）
    │   ├── 克隆 SSID
    │   ├── 对真实 AP 发送去认证攻击
    │   └── 凭据收割
    │
    └── 分段测试
        ├── 客户端隔离
        ├── VLAN 穿越
        └── 企业网络可达性
```
