# 工作流程 - 使用 Tetragon 实现运行时安全

## 部署工作流程

### 阶段 1：观测模式
1. 使用默认 TracingPolicy 安装 Tetragon（不启用执行强制）
2. 收集 7-14 天的基线进程执行数据
3. 分析事件模式，识别正常行为与异常行为
4. 记录每个命名空间和工作负载类型的预期进程

### 阶段 2：检测策略
1. 针对已知攻击模式（容器逃逸、权限提升（Privilege Escalation））创建 TracingPolicy
2. 配置事件导出至 SIEM（Elasticsearch、Splunk 或 Datadog）
3. 基于 TracingPolicy 匹配结果构建告警规则
4. 通过红队演练（Red Teaming）验证检测准确性

### 阶段 3：执行强制
1. 对高可信威胁（已知恶意软件二进制文件）启用 Sigkill 动作
2. 对非特权容器中的危险系统调用启用 Override 动作
3. 实施渐进式响应——先告警，确认后再封锁
4. 监控执行强制动作中的误报情况

## TracingPolicy 开发工作流程

```
1. 识别威胁 -> 映射至 MITRE ATT&CK 技术
2. 确定内核挂钩点 -> kprobe、tracepoint 或 LSM hook
3. 定义选择器 -> 二进制文件、命名空间、能力过滤器
4. 设置动作 -> Post（观测）、Sigkill（封锁）、Override（拒绝）
5. 在预发布环境测试 -> 先部署到非生产命名空间
6. 通过攻击模拟验证 -> 确认检测有效
7. 部署至生产环境 -> 通过 GitOps 应用
8. 监控误报 -> 按需调整选择器
```

## 事件响应（Incident Response）集成

### Tetragon 检测到威胁时
1. 生成包含完整上下文（Pod、命名空间、二进制文件、参数、能力）的事件
2. 通过 JSON 日志导出或 Prometheus 指标将事件发送至 SIEM
3. SOAR 平台接收告警并触发响应手册（Playbook）
4. 自动化动作：隔离 Pod 网络（通过 Cilium NetworkPolicy）、采集取证数据
5. 安全团队收到含 Kubernetes 上下文的富化告警

### 取证数据采集
```bash
# 导出特定 Pod 的近期事件
tetra getevents --namespace <ns> --pod <pod-name> \
  --since 1h -o json > /forensics/tetragon-events.json

# 获取可疑活动的进程树
tetra getevents --process-pid <pid> --ancestors 5 -o compact
```

## 运维手册

### 每日检查
- 查看 `tetragon_missed_events_total` 指标，排查事件缓冲区溢出
- 检查所有节点上 Tetragon DaemonSet 的健康状态
- 查看新 TracingPolicy 的匹配计数

### 每周检查
- 分析频率最高的前 10 种事件类型
- 查看执行强制动作日志中的误报情况
- 根据最新威胁情报（Threat Intelligence）更新 TracingPolicy

### 每月检查
- 性能影响评估（每节点 CPU/内存开销）
- 与红队合作进行 TracingPolicy 有效性评审
- 将 Tetragon 升级至最新稳定版本
