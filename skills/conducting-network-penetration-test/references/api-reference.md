# API 参考：网络渗透测试代理

## 概述

自动化网络渗透测试：主机发现、带服务检测的 TCP SYN 扫描、使用 NSE 脚本的漏洞扫描、SMB 枚举和 SSL 审计。仅适用于授权渗透测试。

## 依赖

| 包 | 版本 | 用途 |
|---------|---------|---------|
| python-nmap | >=0.7.1 | Nmap 扫描编排 |

## CLI 用法

```bash
# 完整渗透测试
python agent.py --target 192.168.1.0/24 --ports 1-10000 --output report.json

# 仅主机发现
python agent.py --target 10.0.0.0/24 --discovery-only
```

## 关键函数

### `host_discovery(target_network)`
使用 ARP ping 和 ICMP 回显及常用端口上的 TCP ACK 探测来发现活跃主机。

### `port_scan(target, ports, scan_type)`
执行带服务版本检测（`-sV`）、操作系统检测（`-O`）和 Banner 抓取的 TCP SYN 扫描。

### `vulnerability_scan(target, ports)`
运行 Nmap 漏洞脚本（`vulners`、`vulscan`）来识别已检测服务的 CVE。

### `smb_enumeration(target)`
通过端口 139/445 上的 Nmap 脚本枚举 SMB 共享、用户和操作系统信息。

### `ssl_audit(target, port)`
使用 `ssl-enum-ciphers` 和 `ssl-cert` 审计 SSL/TLS 密码套件和证书详情。

### `dns_enumeration(domain)`
使用 `dns-brute` NSE 脚本执行 DNS 子域名暴力枚举。

### `classify_findings(scan_results, vuln_results)`
根据脚本输出分析，按严重程度（Critical、High、Medium）对漏洞进行分类。

## 使用的 Nmap 扫描类型

| 参数 | 用途 |
|----------|---------|
| `-sn -PE -PA` | 主机发现（ping 扫描） |
| `-sS -sV -O` | SYN 扫描（带版本和操作系统检测） |
| `--script=vulners` | CVE 漏洞查询 |
| `--script=smb-enum-shares` | SMB 共享枚举 |
| `--script=ssl-enum-ciphers` | SSL/TLS 密码审计 |
| `--script=dns-brute` | DNS 子域名枚举 |

## 输出 Schema

```json
{
  "hosts": [{"ip": "...", "hostname": "..."}],
  "services": [{"ip": "...", "services": [{"port": 80, "service": "http"}]}],
  "vulnerabilities": [{"host": "...", "severity": "Critical", "details": {...}}],
  "summary": {"critical": 3, "high": 12, "medium": 45}
}
```
