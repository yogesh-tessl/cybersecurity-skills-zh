# ICS 异常检测 — API 参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| pymodbus | `pip install pymodbus` | Modbus TCP/RTU 客户端 |
| requests | `pip install requests` | 历史数据服务器和 SIEM API 访问 |

## Modbus TCP 协议

| 功能码 | 名称 | 风险 |
|---------------|------|------|
| 1 | 读取线圈 | 低 |
| 3 | 读取保持寄存器 | 低 |
| 5 | 写单个线圈 | 中 |
| 6 | 写单个寄存器 | 中 |
| 15 | 写多个线圈 | 高 |
| 16 | 写多个寄存器 | 高 |
| 43 | 读取设备标识 | 侦察 |

## 常用 ICS 端口

| 端口 | 协议 | 描述 |
|------|----------|-------------|
| 502 | Modbus TCP | PLC 通信 |
| 102 | S7comm | 西门子 S7 PLC |
| 44818 | EtherNet/IP | Allen-Bradley / Rockwell |
| 20000 | DNP3 | 分布式网络协议 |
| 4840 | OPC-UA | OPC 统一架构 |
| 47808 | BACnet | 楼宇自动化 |

## pymodbus 客户端用法

```python
from pymodbus.client import ModbusTcpClient
client = ModbusTcpClient("192.168.1.10", port=502)
client.connect()
result = client.read_holding_registers(0, count=10, slave=1)
print(result.registers)
client.close()
```

## 异常检测阈值

| 指标 | 阈值 | 严重级别 |
|--------|-----------|----------|
| 异常功能码 | FC 8, 17, 43, 90+ | 高 |
| 写入频率 > 100次/分 | 突发写入 | 严重 |
| 异常响应 | 任意异常码 | 中 |
| 新源IP访问PLC | 未授权访问 | 严重 |

## 外部参考

- [pymodbus 文档](https://pymodbus.readthedocs.io/)
- [ICS-CERT 安全公告](https://www.cisa.gov/ics-advisories)
- [NIST SP 800-82 ICS安全指南](https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final)
