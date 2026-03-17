# API参考：检测Modbus协议异常

## Modbus协议限制

| 参数 | 最大值 |
|-----------|--------------|
| 线圈读取数量 | 2000 |
| 寄存器读取数量 | 125 |
| 寄存器写入数量 | 123 |
| 单元ID范围 | 1-247 |
| PDU大小 | 253字节 |

## 异常检测方法

| 异常 | 检测 | 严重级别 |
|---------|-----------|----------|
| 时序偏差 | 轮询间隔超出容差 | 中-高 |
| 过度读取 | 数量超过协议限制 | 高 |
| 无效功能码 | 不在标准集中 | 高 |
| Modbus扫描 | 来自来源的唯一功能码超过5个 | 高 |
| 寄存器范围违规 | 地址超出配置范围 | 中 |

## Zeek Modbus日志字段

```
#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p func exception quantity
```

## Suricata Modbus规则

```
alert modbus any any -> any 502 (msg:"Modbus Invalid Function Code"; \
  modbus: function !1,!2,!3,!4,!5,!6,!15,!16; sid:4000001;)
alert modbus any any -> any 502 (msg:"Modbus Excessive Register Read"; \
  modbus: function 3; modbus: quantity > 125; sid:4000002;)
```

## Scapy Modbus分析

```python
from scapy.contrib.modbus import ModbusADURequest
from scapy.all import rdpcap

pkts = rdpcap("modbus.pcap")
for pkt in pkts:
    if pkt.haslayer(ModbusADURequest):
        print(f"FC={pkt.funcCode} Len={pkt.len}")
```

## 基线监控

```python
# 预期轮询行为
expected_interval = 1.0  # 秒
tolerance = 0.5
# 如果间隔 < 0.5s 或 > 3.0s 则告警
```

## CLI用法

```bash
python agent.py --modbus-log modbus.log
python agent.py --modbus-log modbus.log --expected-interval 2.0
```
