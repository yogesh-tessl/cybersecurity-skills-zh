# 工作流程 - 容器逃逸检测

## 工作流程 1：实时检测流水线

```
[容器系统调用（Syscall）] --> [eBPF/内核模块] --> [Falco 引擎]
        |                                             |
        v                                             v
  系统调用捕获                               规则评估
  （setns、mount、                               |
   ptrace 等）                    +-------------+-------------+
                                    |                           |
                                    v                           v
                              规则匹配                      无匹配
                                    |                       （正常）
                                    v
                          [生成告警]
                                    |
                          +---------+---------+
                          |         |         |
                          v         v         v
                       Slack     SIEM     PagerDuty
                       告警      日志     事件创建
```

## 工作流程 2：逃逸尝试调查

```
步骤 1：告警分诊
  - 识别容器、镜像、命名空间
  - 检查容器是否为特权（privileged）模式
  - 确定所尝试的逃逸向量

步骤 2：立即遏制
  - kubectl delete pod <pod-name> -n <namespace>（如正在发生逃逸）
  - kubectl cordon <node>（如节点已失陷）
  - 对节点实施网络隔离

步骤 3：取证数据收集
  - 捕获容器文件系统: docker export <id> > container.tar
  - 收集 Falco 事件构建时间线
  - 转储进程树: ps auxf
  - 检查主机上是否有新进程
  - 审计日志: ausearch -k container_escape

步骤 4：根因分析
  - 容器是否处于特权模式？
  - 授予了哪些 capabilities？
  - 是否挂载了 Docker socket？
  - 利用了哪个漏洞（vulnerability）？

步骤 5：修复整改
  - 修补内核/运行时漏洞
  - 移除多余的 capabilities
  - 应用 PSS（Pod Security Standards）受限配置文件
  - 更新 seccomp 配置文件
```

## 工作流程 3：主动逃逸面审计

```
[清点所有容器] --> [检查逃逸风险因素]
                                        |
                            +-----------+-----------+
                            |           |           |
                            v           v           v
                     是否特权？  是否挂载   是否使用
                     CAP_SYS_ADMIN? Docker socket? 宿主命名空间/hostPID?
                            |           |           |
                            +-----------+-----------+
                                        |
                                        v
                            [为每个容器计算风险评分]
                                        |
                              +---------+---------+
                              |                   |
                              v                   v
                        高风险              低风险
                        立即修复            持续监控
```
