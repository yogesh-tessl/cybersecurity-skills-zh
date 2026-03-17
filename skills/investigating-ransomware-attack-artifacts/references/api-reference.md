# API 参考：调查勒索软件攻击制品

## VirusTotal API v3

| 端点 | 方法 | 描述 |
|------|------|------|
| `/api/v3/files/{hash}` | GET | 通过 MD5/SHA-256 查询勒索软件样本 |
| `/api/v3/files` | POST | 上传勒索软件样本进行分析 |
| `/api/v3/files/{id}/behaviour_summary` | GET | 获取行为分析结果 |

## ID Ransomware

| 端点 | 方法 | 描述 |
|------|------|------|
| `https://id-ransomware.malwarehunterteam.com/` | POST | 上传勒索软件留言或加密样本以识别变种 |

## No More Ransom 项目

| 资源 | 描述 |
|------|------|
| `https://www.nomoreransom.org/crypto-sheriff.php` | 检查已识别变种是否有免费解密器 |

## MalwareBazaar API

| 端点 | 方法 | 描述 |
|------|------|------|
| `https://mb-api.abuse.ch/api/v1/` | POST | 通过哈希、标签或签名查询勒索软件样本 |

## 关键库

- **requests**：用于 VirusTotal 和 ID Ransomware API 调用的 HTTP 客户端
- **hashlib**（标准库）：计算勒索软件样本和留言的 MD5/SHA-256 哈希
- **re**（标准库）：从留言中提取比特币地址、Tor .onion 站点和电子邮件
- **csv**（标准库）：解析导出的 Windows 事件日志数据
- **pathlib**（标准库）：递归文件系统遍历以发现制品

## 勒索软件 IoC 模式

| 模式 | 正则表达式 | 描述 |
|------|-----------|------|
| 比特币 | `[13][a-km-zA-HJ-NP-Z1-9]{25,34}` | 旧版比特币地址 |
| 比特币 Bech32 | `bc1[a-z0-9]{39,59}` | SegWit 比特币地址 |
| Monero | `4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}` | Monero 钱包地址 |
| Tor 站点 | `[a-z2-7]{16,56}\.onion` | Tor 隐藏服务域名 |

## 配置

| 变量 | 描述 |
|------|------|
| `VT_API_KEY` | 用于哈希查询和样本提交的 VirusTotal API 密钥 |

## 参考资料

- ID Ransomware: https://id-ransomware.malwarehunterteam.com/
- No More Ransom 项目: https://www.nomoreransom.org/
- CISA Stop Ransomware: https://www.cisa.gov/stopransomware
- VirusTotal API v3: https://docs.virustotal.com/reference/overview
