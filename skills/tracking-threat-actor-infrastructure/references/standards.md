# 标准与框架参考

## STIX 2.1 基础设施对象
```json
{
  "type": "infrastructure",
  "name": "C2 Server",
  "infrastructure_types": ["command-and-control"],
  "description": "Cobalt Strike TeamServer at 198.51.100.1",
  "first_seen": "2025-01-01T00:00:00Z",
  "last_seen": "2025-06-01T00:00:00Z"
}
```

## 入侵分析钻石模型（Diamond Model of Intrusion Analysis）
- **对手（Adversary）**：威胁行为者或组织
- **能力（Capability）**：工具、技术和恶意软件
- **基础设施（Infrastructure）**：C2 服务器、域名、托管服务
- **受害者（Victim）**：被攻击的组织或个人

## 基础设施类型（STIX 词汇表）
- command-and-control（命令与控制）、botnet（僵尸网络）、exfiltration（数据外泄）、hosting-malware（恶意软件托管）
- hosting-target-lists（目标列表托管）、phishing（钓鱼）、staging（暂存）、undefined（未定义）

## 网络指纹识别方法
| 方法 | 类型 | 描述 |
|--------|------|-------------|
| JARM | 主动 | 通过 10 次 TLS 握手获取的 TLS 服务端指纹 |
| JA3S | 被动 | 从 TLS 协商中提取的 Server Hello 哈希 |
| JA3 | 被动 | 用于客户端指纹识别的 Client Hello 哈希 |
| 网站图标哈希（Favicon Hash） | 主动 | HTTP favicon 文件哈希 |
| HTTP 响应头 | 主动/被动 | 服务器横幅和响应头指纹 |
| SSH 密钥 | 主动 | SSH 宿主密钥指纹 |

## 被动 DNS 记录类型
- A/AAAA：域名到 IP 映射
- CNAME：域名别名
- MX：邮件服务器记录
- NS：域名服务器记录
- TXT：文本记录（SPF、DKIM、验证）

## 参考资料
- [钻石模型论文](https://www.activeresponse.org/wp-content/uploads/2013/07/diamond.pdf)
- [STIX 基础设施](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html#_jo3k1o6lr9)
- [JARM](https://github.com/salesforce/jarm)
- [JA3/JA3S](https://github.com/salesforce/ja3)
