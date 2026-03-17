# API 参考：执行 SSL/TLS 安全评估

## sslyze Python API

```python
from sslyze import Scanner, ServerScanRequest, ServerNetworkLocation

location = ServerNetworkLocation(hostname="example.com", port=443)
request = ServerScanRequest(server_location=location)
scanner = Scanner()
scanner.queue_scans([request])

for result in scanner.get_results():
    scan = result.scan_result
    # 访问各个扫描命令结果
    tls12 = scan.tls_1_2_cipher_suites
    cert = scan.certificate_info
    heartbleed = scan.heartbleed
```

安装：`pip install sslyze`

## 扫描命令属性

| 属性 | 检查项 |
|------|--------|
| ssl_2_0_cipher_suites | SSLv2 支持（必须禁用） |
| ssl_3_0_cipher_suites | SSLv3 支持（必须禁用） |
| tls_1_0_cipher_suites | TLS 1.0（已弃用） |
| tls_1_1_cipher_suites | TLS 1.1（已弃用） |
| tls_1_2_cipher_suites | TLS 1.2（当前） |
| tls_1_3_cipher_suites | TLS 1.3（推荐） |
| certificate_info | 证书链验证 |
| heartbleed | CVE-2014-0160 Heartbleed |
| robot | ROBOT RSA oracle 攻击 |
| openssl_ccs_injection | CVE-2014-0224 |
| session_renegotiation | 客户端发起的重协商 |

## 弱加密套件关键词

| 关键词 | 风险 | 描述 |
|--------|------|------|
| RC4 | 高 | 已破解的流密码 |
| DES / 3DES | 高 | 弱分组密码 |
| NULL | 严重 | 无加密 |
| EXPORT | 严重 | 弱出口级密码 |
| anon | 严重 | 无认证 |

## sslyze CLI

```bash
sslyze example.com --regular
sslyze example.com --certinfo --tlsv1_2 --heartbleed --robot
sslyze example.com --json_out results.json
```

## 参考资料

- sslyze GitHub：https://github.com/nabla-c0d3/sslyze
- sslyze 文档：https://nabla-c0d3.github.io/sslyze/documentation/
- sslyze PyPI：https://pypi.org/project/sslyze/
- Mozilla TLS 配置：https://wiki.mozilla.org/Security/Server_Side_TLS
