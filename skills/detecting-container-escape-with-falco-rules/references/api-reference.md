# API 参考：使用 Falco 规则检测容器逃逸

## Falco CLI

```bash
falco --version                           # 检查版本
falco --validate /path/to/rules.yaml      # 验证规则语法
falco -r /etc/falco/rules.d/escape.yaml   # 加载特定规则
falco --list                              # 列出所有可用字段
falco --list-events                       # 列出支持的系统调用
```

## Falco 规则语法

```yaml
- rule: <名称>
  desc: <描述>
  condition: <过滤表达式>
  output: <带字段的告警消息>
  priority: <Emergency|Alert|Critical|Error|Warning|Notice|Informational|Debug>
  tags: [tag1, tag2]
  enabled: true
```

## 关键 Falco 过滤字段

| 字段 | 描述 |
|------|------|
| `container` | 如果事件来自容器则为 True |
| `spawned_process` | 如果产生了新进程则为 True |
| `proc.name` | 进程名称 |
| `proc.cmdline` | 完整命令行 |
| `proc.pname` | 父进程名称 |
| `fd.name` | 文件描述符名称/路径 |
| `container.name` | 容器名称 |
| `container.image.repository` | 镜像仓库 |
| `container.privileged` | 如果是特权容器则为 True |
| `proc.is_exe_upper_layer` | 二进制文件不在原始镜像中 |
| `evt.type` | 系统调用类型（setns, unshare, mount） |

## Falco JSON 输出格式

```json
{
  "time": "2024-01-15T10:30:00.000Z",
  "rule": "Container Escape Binary Execution",
  "priority": "Critical",
  "source": "syscall",
  "output": "Escape binary in container...",
  "output_fields": {
    "user.name": "root",
    "proc.cmdline": "nsenter -t 1 -m -u -i -n",
    "container.name": "attacker-pod"
  },
  "tags": ["container", "escape", "T1611"]
}
```

## Falcosidekick 告警路由

```yaml
config:
  slack:
    webhookurl: "https://hooks.slack.com/services/XXX"
    minimumpriority: "critical"
  elasticsearch:
    hostport: "https://es:9200"
    index: "falco-alerts"
```

## Helm 部署

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true
```

## CLI 用法

```bash
python agent.py --check-status
python agent.py --validate-rules /etc/falco/rules.d/escape.yaml
python agent.py --parse-alerts /var/log/falco/events.json --min-priority Warning
python agent.py --generate-rules > escape-rules.yaml
```
