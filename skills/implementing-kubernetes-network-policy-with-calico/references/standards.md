# 标准与参考 - 使用 Calico 实现 Kubernetes 网络策略

## 行业标准

### NIST SP 800-190：应用程序容器安全指南
- 第 4.4 节：容器网络 - 使用网络策略隔离容器网络流量
- 第 5.3 节：网络安全 - 在容器之间实现微分段
- 建议采用默认拒绝策略并明确允许列表

### CIS Kubernetes Benchmark v1.8
- 5.3.1：确保正在使用的 CNI 支持网络策略
- 5.3.2：确保所有命名空间已定义网络策略
- 5.3.3：确保默认命名空间不包含任何 Pod

### NIST SP 800-53 Rev 5
- SC-7：边界保护 - 实施网络分段控制
- AC-4：信息流强制执行 - 控制 Pod 之间的网络流量
- SC-7(5)：默认拒绝/例外允许

### NSA/CISA Kubernetes 加固指南 v1.2
- 第 3 节：网络分离和加固
  - 使用网络策略隔离工作负载
  - 实施默认拒绝入口和出口策略
  - 将 Pod 间通信限制在最小必要范围

## Calico 文档参考

| 资源 | URL |
|----------|-----|
| Calico NetworkPolicy | https://docs.tigera.io/calico/latest/network-policy/get-started/calico-policy/calico-network-policy |
| Kubernetes 策略教程 | https://docs.tigera.io/calico/latest/network-policy/get-started/kubernetes-policy/kubernetes-policy-basic |
| GlobalNetworkPolicy | https://docs.tigera.io/calico/latest/reference/resources/globalnetworkpolicy |
| 策略层级 | https://docs.tigera.io/calico-enterprise/latest/network-policy/policy-tiers/tiered-policy |
| Calico eBPF 数据平面 | https://docs.tigera.io/calico/latest/operations/ebpf/enabling-ebpf |

## 零信任网络模型

### 应用原则
1. **永不信任，始终验证** - 默认拒绝 Pod 间所有流量
2. **最小权限访问** - 仅允许特定的必要通信路径
3. **微分段** - 在 Pod 到 Pod 粒度隔离工作负载
4. **基于身份的策略** - 使用服务账户和标签进行策略选择
5. **持续监控** - 记录并告警拒绝的流量模式

## 合规映射

### PCI DSS v4.0
- 要求 1.2.1：限制入站和出站流量至必要范围
- 要求 1.3.1：入站流量限制至必要范围
- 要求 1.3.2：出站流量限制至必要范围

### SOC 2 Type II
- CC6.1：逻辑访问安全 - 组件之间的网络隔离
- CC6.6：网络边界 - 在网络边界限制访问

### HIPAA
- 164.312(e)(1)：传输安全 - 保护服务间传输中的数据
