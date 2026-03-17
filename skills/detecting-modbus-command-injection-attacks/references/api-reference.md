# API参考：检测Modbus命令注入攻击

## Modbus功能码

| 代码 | 功能 | 风险 |
|------|----------|------|
| 1 | Read Coils | 读取 |
| 3 | Read Holding Registers | 读取 |
| 5 | Write Single Coil | 写入（危险） |
| 6 | Write Single Register | 写入（危险） |
| 15 | Write Multiple Coils | 写入（危险） |
| 16 | Write Multiple Registers | 写入（危险） |
| 8 | Diagnostics | 诊断 |

## Zeek Modbus日志

```
#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p func
```

## Suricata Modbus规则

```
alert modbus any any -> any 502 (msg:"Modbus Write Coil"; \
  modbus: function 5; sid:3000001;)
alert modbus any any -> any 502 (msg:"Modbus Write Multiple Registers"; \
  modbus: function 16; sid:3000002;)
```

## pymodbus库

```python
from pymodbus.client import ModbusTcpClient

client = ModbusTcpClient("192.168.1.100", port=502)
client.connect()
result = client.read_holding_registers(0, 10, slave=1)
print(result.registers)
client.close()
```

## Scapy Modbus解析

```python
from scapy.contrib.modbus import ModbusADURequest
from scapy.all import rdpcap

pkts = rdpcap("modbus.pcap")
for pkt in pkts:
    if pkt.haslayer(ModbusADURequest):
        print(f"Function: {pkt.funcCode}")
```

## 检测阈值

| 异常 | 阈值 | 严重级别 |
|---------|-----------|----------|
| 写入洪水 | 60秒内超过20次写入 | 严重 |
| 未知功能码 | 任何 | 高 |
| 未授权主站 | 不在允许列表中 | 严重 |

## CLI用法

```bash
python agent.py --zeek-log modbus.log
python agent.py --zeek-log modbus.log --authorized-masters 10.0.0.1 10.0.0.2
```
