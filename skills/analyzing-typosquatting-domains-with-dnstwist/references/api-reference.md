# API 参考：使用 dnstwist 检测域名抢注

## dnstwist CLI

### 语法
```bash
dnstwist example.com                    # 基础扫描
dnstwist -r example.com                 # 解析 DNS
dnstwist -r -f json example.com         # JSON 格式输出
dnstwist -r -f csv example.com          # CSV 格式输出
dnstwist -r --ssdeep example.com        # 模糊哈希比对
dnstwist -r --phash example.com         # 感知哈希（截图）
dnstwist -r -w wordlist.txt example.com # 基于字典
dnstwist --nameservers 8.8.8.8 example.com  # 自定义 DNS
```

### 模糊技术
| 技术 | 描述 |
|-----------|-------------|
| Addition | 附加字符：`examplea.com` |
| Bitsquatting | 位翻转：`dxample.com` |
| Homoglyph | 外观相似字符：`examp1e.com` |
| Hyphenation | 插入连字符：`exam-ple.com` |
| Insertion | 插入字符：`exaample.com` |
| Omission | 删除字符：`examle.com` |
| Repetition | 重复字符：`exxample.com` |
| Replacement | 键盘相邻键：`rxample.com` |
| Subdomain | 插入点：`ex.ample.com` |
| Transposition | 交换字符：`exmaple.com` |
| Vowel-swap | 替换元音：`exomple.com` |

### 输出字段
| 字段 | 描述 |
|-------|-------------|
| `fuzzer` | 使用的技术 |
| `domain` | 置换后的域名 |
| `dns_a` | A 记录 IP 地址 |
| `dns_aaaa` | AAAA 记录地址 |
| `dns_mx` | 邮件服务器记录 |
| `dns_ns` | 域名服务器记录 |
| `geoip` | GeoIP 国家 |
| `whois_registrar` | 域名注册商 |
| `ssdeep_score` | 模糊哈希相似度（0-100） |

## Python 集成

### 安装
```bash
pip install dnstwist
```

### 通过 subprocess 调用 CLI
```python
import subprocess, json
result = subprocess.run(
    ["dnstwist", "-r", "-f", "json", "example.com"],
    capture_output=True, text=True)
domains = json.loads(result.stdout)
for d in domains:
    if d.get("dns_a"):
        print(f"{d['domain']} -> {d['dns_a']}")
```

## WHOIS 查询
```python
import whois
w = whois.whois("suspicious-domain.com")
print(w.creation_date, w.registrar)
```

## VirusTotal 域名检查
```bash
curl -H "x-apikey: KEY" \
  "https://www.virustotal.com/api/v3/domains/<domain>"
```
