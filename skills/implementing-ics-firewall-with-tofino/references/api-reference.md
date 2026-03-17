# API参考：使用Tofino实现ICS防火墙

## OT协议端口

| 协议 | 端口 | 层 | DPI支持 |
|------|------|-----|---------|
| Modbus/TCP | 502 | TCP | 是 |
| EtherNet/IP | 44818 | TCP/UDP | 是 |
| DNP3 | 20000 | TCP | 是 |
| OPC UA | 4840 | TCP | 是 |
| S7comm | 102 | TCP | 是 |
| BACnet | 47808 | UDP | 是 |
| IEC 61850 MMS | 102 | TCP | 是 |

## 高风险Modbus功能码

| 代码 | 功能 | 风险 |
|------|------|------|
| 5 | Write Single Coil | HIGH |
| 6 | Write Single Register | HIGH |
| 15 | Write Multiple Coils | HIGH |
| 16 | Write Multiple Registers | HIGH |
| 22 | Mask Write Register | HIGH |

## Tofino Xenon配置

```xml
<TofinoRule>
  <Action>Allow</Action>
  <Source>192.168.1.10</Source>
  <Destination>192.168.1.50</Destination>
  <Protocol>Modbus</Protocol>
  <Port>502</Port>
  <DPI enabled="true">
    <AllowedFunctions>1,2,3,4</AllowedFunctions>
  </DPI>
  <Logging>true</Logging>
</TofinoRule>
```

## 规则审计检查

| 检查项 | 严重程度 | 描述 |
|--------|---------|------|
| Allow-any-any | CRITICAL | 过于宽松的规则 |
| 无默认拒绝 | CRITICAL | 末尾缺少全部拒绝规则 |
| OT协议无DPI | HIGH | 缺少深度包检测 |
| 允许写入功能 | HIGH | 允许Modbus写入码 |
| 允许但无日志记录 | MEDIUM | 无审计跟踪 |

### 参考资料

- Belden Tofino: https://www.belden.com/products/industrial-networking/cybersecurity
- IEC 62443-3-3: 工业自动化安全
- NIST SP 800-82: ICS安全指南
