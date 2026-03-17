# SCADA攻击检测 — API参考

## 库

| 库 | 安装 | 用途 |
|---------|---------|---------|
| pymodbus | `pip install pymodbus` | 用于PLC交互的Modbus TCP客户端 |
| requests | `pip install requests` | SIEM和历史数据服务器API查询 |

## 常用SCADA协议和端口

| 端口 | 协议 | 厂商/用途 |
|------|----------|------------|
| 502 | Modbus TCP | 通用PLC通信 |
| 102 | S7comm (ISO-TSAP) | 西门子S7 PLC |
| 44818 | EtherNet/IP CIP | Allen-Bradley / Rockwell |
| 20000 | DNP3 | 电网、水务系统 |
| 4840 | OPC-UA | 通用ICS集成 |
| 47808 | BACnet | 楼宇自动化 |
| 34962 | PROFINET RT | 西门子分布式I/O |

## Modbus攻击指标

| 指标 | 描述 | 严重级别 |
|-----------|-------------|----------|
| 广播单元ID（0/255） | 同时访问所有设备 | 严重 |
| 从IT网络写入线圈 | 未授权的过程控制变更 | 严重 |
| 异常功能码（8、17、43） | 诊断/侦察命令 | 高 |
| 批量寄存器读取 | 从PLC内存数据外泄 | 中 |

## S7comm连接请求（COTP CR）

| 字段 | 值 | 描述 |
|-------|-------|-------------|
| TPKT版本 | 0x03 | ISO传输报头 |
| COTP PDU类型 | 0xe0 | 连接请求 |
| 源TSAP | 0x0100 | 客户端地址 |
| 目标TSAP | 0x0102 | PLC机架/槽位 |

## MITRE ATT&CK for ICS

| 技术 | ID | 描述 |
|-----------|----|-------------|
| 点和标签识别 | T0861 | 枚举过程数据点 |
| 未授权命令消息 | T0855 | 向控制器发送流氓命令 |
| 修改控制器任务 | T0821 | 更改PLC程序逻辑 |
| 拒绝服务 | T0814 | 中断SCADA通信 |

## 外部参考

- [pymodbus文档](https://pymodbus.readthedocs.io/)
- [MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/)
- [CISA ICS安全公告](https://www.cisa.gov/ics-advisories)
- [NIST SP 800-82 修订版3](https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final)
