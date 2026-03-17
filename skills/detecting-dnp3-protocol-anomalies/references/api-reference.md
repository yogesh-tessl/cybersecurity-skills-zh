# API参考：检测DNP3协议异常

## DNP3功能码

| 代码 | 名称 | 风险级别 |
|------|------|------------|
| 0x01 | READ | 正常 |
| 0x02 | WRITE | 注意 |
| 0x03 | SELECT | 注意 |
| 0x04 | OPERATE | 严重 |
| 0x05 | DIRECT_OPERATE | 严重 |
| 0x0D | COLD_RESTART | 严重 |
| 0x0E | WARM_RESTART | 严重 |
| 0x10 | INITIALIZE_APPLICATION | 严重 |
| 0x12 | STOP_APPLICATION | 严重 |

## Zeek DNP3日志字段

```
#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p fc_request fc_reply
```

## Zeek DNP3协议分析器

```bash
# 在Zeek中启用DNP3分析器
zeek -C -r capture.pcap protocols/dnp3

# 输出: dnp3.log，包含功能码、对象、IIN位
```

## Suricata DNP3规则

```
alert dnp3 any any -> any 20000 (msg:"DNP3 Cold Restart"; \
  dnp3_func:cold_restart; sid:1000001; rev:1;)

alert dnp3 any any -> any 20000 (msg:"DNP3 Direct Operate"; \
  dnp3_func:direct_operate; sid:1000002; rev:1;)
```

## Scapy DNP3解析

```python
from scapy.all import rdpcap
from scapy.contrib.dnp3 import DNP3

packets = rdpcap("dnp3_capture.pcap")
for pkt in packets:
    if pkt.haslayer(DNP3):
        print(pkt[DNP3].func_code)
```

## ICS-CERT检测指标

| 异常 | 检测方法 |
|---------|-----------------|
| 未授权主站 | 源IP不在允许列表中 |
| 突发流量 | 单一来源每秒超过10个事件 |
| 非工作时间命令 | 维护窗口之外的控制操作 |
| 未知功能码 | 不在正常基线中的功能码 |

## CLI用法

```bash
python agent.py --zeek-log dnp3.log
python agent.py --zeek-log dnp3.log --authorized-masters masters.txt
```
