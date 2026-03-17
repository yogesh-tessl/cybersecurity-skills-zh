# API 参考：无线网络渗透测试代理

## 概述

测试 WiFi 安全性：通过信标帧捕获扫描接入点、检测恶意 AP（Evil Twin）、识别弱加密、捕获 WPA2 握手包并分析客户端探测请求。仅适用于授权测试。

## 依赖

| 包 | 版本 | 用途 |
|---------|---------|---------|
| scapy | >=2.5 | 信标/探测帧捕获、解认证帧发送 |
| aircrack-ng | >=1.7 | 握手包捕获与破解（子进程） |

## CLI 用法

```bash
# 首先启用监控模式
sudo airmon-ng start wlan0

# 运行无线渗透测试
python agent.py --interface wlan0mon --duration 60 \
  --known-ssids "CorpWiFi" "GuestWiFi" \
  --known-bssids "AA:BB:CC:DD:EE:FF" --output report.json
```

## 关键函数

### `scan_access_points(interface, duration)`
捕获 Dot11Beacon 帧，发现含 SSID、BSSID、信道和加密类型的接入点。

### `detect_rogue_aps(discovered_aps, known_ssids, known_bssids)`
将发现的 AP 与已知基础设施进行对比，检测 Evil Twin 攻击。

### `detect_weak_encryption(access_points)`
标记开放网络、WEP 及仅 WPA1 配置为弱加密。

### `capture_handshake(interface, target_bssid, channel, output_file, duration)`
使用 airodump-ng 捕获 WPA2 四次握手包。

### `send_deauth(interface, target_bssid, client_mac, count)`
通过 Scapy 发送解认证帧，强制客户端重新连接以便捕获握手包。

### `crack_handshake(cap_file, wordlist)`
使用 aircrack-ng 对捕获的握手包尝试字典攻击。

### `detect_client_probes(interface, duration)`
捕获 Dot11ProbeReq 帧，识别客户端正在寻找的 SSID。

### `check_wps_enabled(interface, target_bssid)`
使用 wash 检测启用了 WPS 的接入点（存在 Reaver 攻击风险）。

## 使用的 Scapy 802.11 层

| 层 | 用途 |
|-------|---------|
| `Dot11Beacon` | 接入点信标帧 |
| `Dot11ProbeReq` | 客户端探测请求帧 |
| `Dot11Auth` | 解认证帧 |
| `Dot11Elt` | 信息元素（SSID、速率） |
| `RadioTap` | 无线电层元数据 |

## 使用的外部工具

| 工具 | 用途 |
|------|---------|
| airmon-ng | 启用监控模式 |
| airodump-ng | 捕获握手包 |
| aircrack-ng | 破解 WPA2 PSK |
| wash | 检测启用 WPS 的 AP |
