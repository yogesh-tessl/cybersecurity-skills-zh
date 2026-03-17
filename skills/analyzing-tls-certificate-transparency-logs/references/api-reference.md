# API 参考：分析 TLS 证书透明度日志

## pycrtsh

```python
from pycrtsh import Crtsh
c = Crtsh()

# 按域名搜索证书
certs = c.search("example.com")      # 精确匹配
certs = c.search("%.example.com")    # 通配符子域名

# 通过 ID 获取证书详情
details = c.get(cert_id, type="id")
details = c.get(sha1_hash, type="sha1")
details = c.get(sha256_hash, type="sha256")
```

## crt.sh REST API（直接调用）

```python
import requests

# JSON 格式输出
resp = requests.get("https://crt.sh/?q=%.example.com&output=json")
records = resp.json()
# 字段：id, issuer_ca_id, issuer_name, common_name,
#       name_value, not_before, not_after, serial_number
```

## certstream（实时证书透明度监控）

```python
import certstream

def callback(message, context):
    if message["message_type"] == "certificate_update":
        all_domains = message["data"]["leaf_cert"]["all_domains"]
        print(all_domains)

certstream.listen_for_events(callback, url="wss://certstream.calidog.io/")
```

## 关键证书字段

| 字段 | 描述 |
|------|------|
| `common_name` | 证书上的主域名 |
| `name_value` | SAN（主题备用名称） |
| `issuer_name` | 证书颁发机构（CA） |
| `not_before` | 签发日期 |
| `not_after` | 到期日期 |

### 参考资料

- pycrtsh: https://pypi.org/project/pycrtsh/
- crt.sh: https://crt.sh/
- certstream: https://certstream.calidog.io/
- CT RFC 6962: https://datatracker.ietf.org/doc/html/rfc6962
