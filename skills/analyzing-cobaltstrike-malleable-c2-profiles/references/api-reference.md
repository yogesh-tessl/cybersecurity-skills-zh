# CobaltStrike Malleable C2 配置文件分析 API 参考

## 安装

```bash
pip install dissect.cobaltstrike
pip install 'dissect.cobaltstrike[full]'   # 含 PCAP 支持
pip install pyMalleableC2                   # 备选解析器
```

## dissect.cobaltstrike API

### 解析 Beacon 配置
```python
from dissect.cobaltstrike.beacon import BeaconConfig

bconfig = BeaconConfig.from_path("beacon.bin")
print(hex(bconfig.watermark))     # 0x5109bf6d
print(bconfig.protocol)           # https
print(bconfig.version)            # BeaconVersion(...)
print(bconfig.settings)           # 完整配置字典
```

### 解析 Malleable C2 配置文件
```python
from dissect.cobaltstrike.c2profile import C2Profile

profile = C2Profile.from_path("amazon.profile")
config = profile.as_dict()
print(config["useragent"])
print(config["http-get.uri"])
print(config["sleeptime"])
```

### PCAP 分析
```bash
# 从 PCAP 提取 beacon
beacon-pcap --extract-beacons traffic.pcap

# 使用私钥解密流量
beacon-pcap -p team_server.pem traffic.pcap --beacon beacon.bin
```

## pyMalleableC2 API

```python
from malleableC2 import Profile

profile = Profile.from_file("amazon.profile")
print(profile.sleeptime)
print(profile.useragent)
print(profile.http_get.uri)
print(profile.http_post.uri)
```

## 关键配置文件设置

| 设置 | 说明 | 检测价值 |
|---------|-------------|-----------------|
| `sleeptime` | 回调间隔（毫秒） | 低值 = 高频 beacon |
| `jitter` | 休眠随机化 % | 时序分析规避 |
| `useragent` | HTTP User-Agent 字符串 | 网络签名 |
| `http-get.uri` | GET 请求 URI 路径 | 基于 URI 的检测 |
| `http-post.uri` | POST 请求 URI 路径 | 基于 URI 的检测 |
| `spawnto_x86` | 32 位注入目标进程 | 进程创建检测 |
| `spawnto_x64` | 64 位注入目标进程 | 进程创建检测 |
| `pipename` | 命名管道模式 | 命名管道监控 |
| `dns_idle` | DNS 空闲 IP 地址 | DNS beacon 检测 |
| `watermark` | 许可证水印 | 操作者溯源 |

## Suricata 规则格式

```
alert http $HOME_NET any -> $EXTERNAL_NET any (
  msg:"MALWARE CobaltStrike C2 URI";
  flow:established,to_server;
  http.uri; content:"/api/v1/status";
  http.header; content:"User-Agent: Mozilla/5.0";
  sid:9000001; rev:1;
)
```

## CLI 用法

```bash
python agent.py --input profile.profile --output report.json
python agent.py --input parsed_config.json --output report.json
```

## 参考资料

- dissect.cobaltstrike
- pyMalleableC2
- Unit42 分析
- 配置提取器
