# API参考：实施OT事件响应剧本

## ICS-CERT事件类别

| 类别 | 严重程度 | 描述 | 响应时间 |
|------|---------|------|---------|
| 未授权访问 | P1 - 严重 | PLC/HMI/SIS未授权访问 | 立即 |
| 恶意软件/勒索软件 | P1 - 严重 | OT网络恶意软件（EKANS、Triton） | 立即 |
| DoS/DDoS | P1 - 严重 | OT通信中断 | 立即 |
| 网络入侵 | P2 - 高 | IT-OT边界被突破 | < 4小时 |
| 侦察 | P3 - 中 | 检测到OT网络扫描 | < 24小时 |
| 策略违规 | P4 - 低 | 未授权配置变更 | < 72小时 |

## Purdue模型遏制区域

| 层级 | 名称 | 遏制操作 |
|------|------|---------|
| L0 | 物理过程 | 手动控制，验证SIS |
| L1 | 基本控制（PLC、SIS） | 隔离网络，不要断电 |
| L2 | 监控（HMI、SCADA） | 断开HMI，激活备用 |
| L3 | 运营（历史服务器） | 隔离网段，保留日志 |
| L3.5 | DMZ | 切断IT-OT桥接 |
| L4-5 | 企业IT | 标准IT IR程序 |

## NIST SP 800-82 IR控制措施

| 控制 | 标题 | OT考虑事项 |
|------|------|-----------|
| IR-1 | IR策略 | 必须涵盖安全关键系统 |
| IR-4 | 事件处理 | 包含OT工程团队 |
| IR-5 | 事件监控 | OT中仅被动监控 |
| IR-6 | 事件报告 | CISA ICS-CERT 72小时内 |
| IR-8 | IR计划 | 独立的OT和IT剧本 |

## SANS PICERL框架（OT版）

| 阶段 | OT特定操作 |
|------|-----------|
| 准备 | 维护PLC备份程序，定义安全状态 |
| 识别 | 将OT告警与过程异常相关联 |
| 遏制 | 不中断过程的网络隔离 |
| 清除 | 从已知良好的PLC/HMI配置恢复 |
| 恢复 | 在操作员验证下分阶段重启 |
| 经验教训 | 更新OT特定TTP和检测规则 |

## 报告义务

| 机构 | 时间框架 | 触发条件 |
|------|---------|---------|
| CISA ICS-CERT | 72小时 | 关键基础设施影响 |
| 行业ISAC | 48小时 | 行业相关威胁 |
| TSA（管道） | 12小时 | 管道网络安全事件 |
| NERC（电力） | 1小时 | 网络安全事件 |

### 参考资料

- NIST SP 800-82 Rev 3: https://csrc.nist.gov/publications/detail/sp/800-82/rev-3/final
- IEC 62443-4-2: https://www.isa.org/standards-and-publications/isa-standards/isa-iec-62443-series-of-standards
- CISA ICS-CERT: https://www.cisa.gov/topics/industrial-control-systems
