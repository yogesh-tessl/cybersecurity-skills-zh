# API参考：为OT实施网络分段

## Purdue参考模型

| 层级 | 名称 | 资产 |
|------|------|------|
| 0 | 过程层 | 传感器、执行器、现场设备 |
| 1 | 基本控制层 | PLC、RTU、安全系统 |
| 2 | 监控层 | HMI、SCADA、工程师工作站 |
| 3 | 运营层 | 历史服务器、MES、OPC服务器 |
| 3.5 | DMZ | 数据二极管、补丁服务器 |
| 4 | 企业层 | ERP、邮件、业务应用 |
| 5 | 外部 | 互联网、云、供应商 |

## 区域审计检查项

| 检查项 | 严重程度 | 描述 |
|--------|---------|------|
| 无防火墙 | CRITICAL | 区域边界未受保护 |
| 控制区可访问互联网 | CRITICAL | 0/1级可到达互联网 |
| 无IDS监控 | HIGH | 无入侵检测 |
| 无DPI | HIGH | 无OT协议过滤 |
| IT-OT绕过DMZ | CRITICAL | 4级直接到达1级 |

## 常见OT协议

| 协议 | 端口 | Purdue层级 |
|------|------|-----------|
| Modbus/TCP | 502 | 0-1 |
| EtherNet/IP | 44818 | 0-2 |
| DNP3 | 20000 | 0-1 |
| OPC UA | 4840 | 1-3 |
| S7comm | 102 | 0-1 |

### 参考资料

- IEC 62443: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- NIST SP 800-82: https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final
- CISA ICS安全: https://www.cisa.gov/topics/industrial-control-systems
