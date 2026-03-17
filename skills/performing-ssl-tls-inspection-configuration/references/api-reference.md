# API 参考：SSL/TLS 检查配置

## 检查验证命令

| 命令 | 描述 |
|------|------|
| `openssl s_client -connect host:443 -servername host` | 检查证书颁发者 |
| `curl -v https://host 2>&1 \| grep issuer` | 通过 curl 验证检查 |
| `show system setting ssl-decrypt memory` | PAN-OS 解密统计 |
| `show counter global filter category ssl` | PAN-OS SSL 计数器 |

## CA 部署命令

### Windows（GPO/PowerShell）
| 命令 | 描述 |
|------|------|
| `Import-Certificate -FilePath ca.crt -CertStoreLocation Cert:\LocalMachine\Root` | 安装 CA 证书 |
| `Get-ChildItem Cert:\LocalMachine\Root \| Where Subject -like "*CA*"` | 验证部署 |

### Linux
| 命令 | 描述 |
|------|------|
| `cp ca.crt /usr/local/share/ca-certificates/ && update-ca-certificates` | Ubuntu/Debian |
| `cp ca.crt /etc/pki/ca-trust/source/anchors/ && update-ca-trust` | RHEL/CentOS |

### macOS
| 命令 | 描述 |
|------|------|
| `security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt` | 安装 CA |

## Palo Alto SSL 解密策略

| 设置 | 描述 |
|------|------|
| `ssl-forward-proxy` | 出站 HTTPS 检查 |
| `ssl-inbound-inspection` | 入站到内部服务器检查 |
| `block-expired-certificate yes` | 阻止过期的服务器证书 |
| `min-version tls1-2` | 强制 TLS 1.2 最低版本 |

## 豁免类别

| 类别 | 原因 |
|------|------|
| 证书固定应用 | Apple Update、Microsoft Update、Dropbox |
| 医疗/金融 | HIPAA/PCI 隐私要求 |
| 法律特权 | 律师-客户通信 |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `ssl` | stdlib | TLS 握手、版本测试 |
| `socket` | stdlib | TCP 连接 |
| `subprocess` | stdlib | PowerShell CA 验证 |

## 参考资料

- Palo Alto SSL 解密：https://docs.paloaltonetworks.com/network-security/decryption
- NIST SP 800-52 Rev 2：https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final
- US-CERT HTTPS 检查：https://www.cisa.gov/news-events/alerts/2017/03/13/https-interception-weakens-tls-security
