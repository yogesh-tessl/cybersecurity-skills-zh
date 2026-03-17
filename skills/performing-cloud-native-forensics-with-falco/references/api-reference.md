# API 参考：使用 Falco 执行云原生取证

## Falco 规则 YAML 结构

```yaml
- rule: Shell Spawned in Container
  desc: 检测容器中的 shell
  condition: >
    spawned_process and container
    and proc.name in (bash, sh, zsh)
  output: >
    Shell 生成 (user=%user.name command=%proc.cmdline
    container=%container.name image=%container.image.repository)
  priority: WARNING
  tags: [container, shell, mitre_execution]
```

## Falco 条件字段

| 字段 | 描述 |
|-------|-------------|
| `proc.name` | 进程名称 |
| `proc.cmdline` | 完整命令行 |
| `proc.pname` | 父进程名称 |
| `user.name` | 运行进程的用户 |
| `fd.name` | 文件描述符名称/路径 |
| `container.name` | 容器名称 |
| `container.image.repository` | 容器镜像 |
| `container.privileged` | 特权标志 |
| `evt.type` | 系统调用类型（execve、open、connect） |

## Falco 优先级别

`EMERGENCY > ALERT > CRITICAL > ERROR > WARNING > NOTICE > INFO > DEBUG`

## Falco HTTP API

```python
import requests
# 健康检查
requests.get("http://localhost:8765/healthz")
# 版本信息
requests.get("http://localhost:8765/version")
```

## Helm 部署

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco \
  --set driver.kind=ebpf \
  --set falcosidekick.enabled=true
```

### 参考资料

- Falco: https://falco.org/docs/
- Falco 规则: https://github.com/falcosecurity/rules
- Falcosidekick: https://github.com/falcosecurity/falcosidekick
