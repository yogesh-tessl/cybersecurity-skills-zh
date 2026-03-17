# API 参考：分析 Cobalt Strike 可延展配置文件

## pyMalleableC2

```python
from malleablec2 import Profile
from malleablec2.components import HttpGetBlock, HttpPostBlock, ClientBlock, ServerBlock

# 从文件或字符串解析
p = Profile.from_file("amazon.profile")
p = Profile.from_string(code_string)
p = Profile.from_scratch()

# 设置全局选项
p.set_option("sleeptime", "3000")
p.set_option("jitter", "0")
p.set_option("pipename", "mojo__##")

# HTTP 块
http_get = HttpGetBlock()
http_get.set_option("uri", "/updates")
client = ClientBlock()
client.add_statement("header", "Accept", "*/*")
http_get.add_code_block(client)
p.add_code_block(http_get)

# AST 与重建
print(p.ast.pretty())   # 显示 AST
print(p)                # 重建源码
```

## JARM TLS 指纹识别

```bash
# 扫描单个主机
python3 jarm.py www.example.com

# 指定端口扫描
python3 jarm.py 192.168.1.1 -p 8443

# 从文件批量扫描
python3 jarm.py -i targets.txt -o results.csv
```

指纹格式：62 字符混合哈希
- 前 30 字符：密码套件 + TLS 版本（10 次握手 × 3 字符）
- 后 32 字符：累积扩展的截断 SHA256

## 已知 Cobalt Strike JARM 哈希

| JARM 哈希 | 说明 |
|-----------|-------------|
| `07d14d16d21d21d07c42d41d00041d...` | CS 默认配置 |
| `07d14d16d21d21d00042d41d00041d...` | CS 使用 Java 11 |

## dissect.cobaltstrike（替代方案）

```python
from dissect.cobaltstrike import beacon
b = beacon.BeaconConfig.from_file("beacon.bin")
print(b.protocol, b.port, b.sleeptime)
```

### 参考资料

- pyMalleableC2: https://github.com/byt3bl33d3r/pyMalleableC2
- JARM 扫描器: https://github.com/salesforce/jarm
- dissect.cobaltstrike: https://github.com/fox-it/dissect.cobaltstrike
- C2 JARM 列表: https://github.com/cedowens/C2-JARM
