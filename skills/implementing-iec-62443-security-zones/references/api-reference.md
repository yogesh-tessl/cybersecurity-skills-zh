# API参考：实施IEC 62443安全区域

## Purdue参考模型层级

| 层级 | 名称 | 资产 |
|------|------|------|
| 0 | 过程层 | 传感器、执行器 |
| 1 | 基本控制层 | PLC、RTU、安全控制器 |
| 2 | 区域监控层 | HMI、工程师工作站 |
| 3 | 站点运营层 | 历史服务器、OPC服务器、MES |
| 3.5 | DMZ | 数据二极管、补丁服务器 |
| 4 | 企业层 | ERP、邮件、业务系统 |
| 5 | 外部 | 互联网、云、供应商 |

## IEC 62443安全级别

| SL | 防护对象 |
|----|---------|
| SL1 | 偶然或无意违规 |
| SL2 | 使用简单手段的有意违规 |
| SL3 | 具有中等资源的复杂攻击 |
| SL4 | 具有大量资源的国家级攻击 |

## 区域审计检查项

| 检查项 | 严重程度 | 描述 |
|--------|---------|------|
| 未定义SL-T | CRITICAL | 区域缺少安全级别目标 |
| SL差距（已达到 < 目标） | HIGH | 控制措施低于目标 |
| 无管道控制 | CRITICAL | 未保护的区域边界 |
| IT-OT绕过DMZ | CRITICAL | 4/5级直接到达0/1级 |
| 远程访问无MFA | CRITICAL | 未保护的远程管道 |

## 管道安全控制

| 控制措施 | Purdue边界 | 是否必需 |
|---------|-----------|---------|
| 协议感知防火墙 | L0-L1, L1-L2 | 是 |
| 数据二极管 | L3-DMZ | 推荐 |
| IDS/IPS | L2-L3, DMZ | 是 |
| VPN + MFA | DMZ-外部 | 是 |

### 参考资料

- IEC 62443-3-2: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- NIST SP 800-82: https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final
- Purdue模型: https://www.nist.gov/system/files/documents/2017/04/28/08_Didier_NICE-Workshop.pdf
