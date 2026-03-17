# 域前置 C2 流量检测——API 参考

## 域前置机制

```
TLS ClientHello:  SNI = legitimate-cdn-domain.cloudfront.net
HTTP 请求:        Host: attacker-c2-server.evil.com
```

CDN 根据 SNI 接受 TLS 连接，然后将 HTTP 请求路由到 Host 头中指定的后端。网络监控只能看到合法的 SNI 域名。

## MITRE ATT&CK

| 技术 | ID | 描述 |
|------|----|------|
| 代理：域前置 | T1090.004 | 通过 SNI/Host 不匹配利用 CDN 路由 C2 流量 |

## CDN 提供商识别

### 证书颁发者
| CDN | 证书 CN 模式 |
|-----|------------|
| CloudFront | *.cloudfront.net |
| Azure CDN | *.azureedge.net |
| Cloudflare | sni.cloudflaressl.com |
| Akamai | *.akamaiedge.net |
| Fastly | *.fastly.net |

## 代理日志检测

### Squid 代理日志字段
```
timestamp src_ip CONNECT sni:443 -> status Host: host_header
```

### Palo Alto 威胁 ID
```
Threat ID 86467: Domain fronting detected (SNI/Host mismatch)
```

### Splunk 检测查询
```spl
index=proxy sourcetype=squid OR sourcetype=bluecoat
| eval sni_root=mvindex(split(sni, "."), -2) + "." + mvindex(split(sni, "."), -1)
| eval host_root=mvindex(split(host_header, "."), -2) + "." + mvindex(split(host_header, "."), -1)
| where sni_root != host_root
| stats count by sni, host_header, src_ip
| sort -count
```

## pyOpenSSL 证书检查

```python
from OpenSSL import crypto
import ssl, socket

ctx = ssl.create_default_context()
with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as s:
    s.connect((hostname, 443))
    der_cert = s.getpeercert(True)

x509 = crypto.load_certificate(crypto.FILETYPE_ASN1, der_cert)
subject_cn = x509.get_subject().CN
issuer_cn = x509.get_issuer().CN

for i in range(x509.get_extension_count()):
    ext = x509.get_extension(i)
    if ext.get_short_name() == b"subjectAltName":
        print(str(ext))  # DNS:*.cloudfront.net, DNS:cloudfront.net
```

## CLI 使用方法
```bash
python agent.py --proxy-log squid_access.csv --output fronting_report.json
python agent.py --proxy-log logs.csv --check-certs
```
