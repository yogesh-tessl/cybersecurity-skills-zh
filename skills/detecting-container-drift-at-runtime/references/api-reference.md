# API 参考：检测运行时容器偏移

## Docker Python SDK

```python
import docker
client = docker.from_env()

# 列出运行中的容器
containers = client.containers.list()

# 获取容器详情
container = client.containers.get("container_id")
container.attrs         # 完整检查字典
container.image.id      # 镜像 SHA256
container.image.tags    # ['app:v1.0']

# 文件系统差异（与原始镜像对比）
diff = container.diff()
# 返回: [{"Path": "/tmp/new_file", "Kind": 1}]
# Kind: 0=已修改, 1=已添加, 2=已删除

# 容器检查字段
container.attrs["HostConfig"]["Privileged"]       # bool
container.attrs["HostConfig"]["ReadonlyRootfs"]   # bool
container.attrs["Config"]["Image"]                # 镜像引用
```

## Docker CLI 命令

```bash
# 自创建以来的文件系统变更
docker diff <container>     # A=已添加, C=已变更, D=已删除

# 运行中的进程
docker top <container> -eo pid,user,comm,args

# 镜像摘要验证
docker inspect --format='{{.Image}}' <container>
```

## Falco 偏移检测规则

```yaml
# 检测原始镜像中不存在的二进制文件
condition: spawned_process and container and proc.is_exe_upper_layer = true

# 检测包管理器使用
condition: spawned_process and container and proc.name in (apt, yum, pip, npm)

# 检测 shell 启动
condition: spawned_process and container and proc.name in (bash, sh, dash)
```

## Kubernetes 安全上下文

```yaml
securityContext:
  readOnlyRootFilesystem: true     # 防止偏移
  allowPrivilegeEscalation: false
  runAsNonRoot: true
  capabilities:
    drop: ["ALL"]
```

## 偏移严重性分类

| 指标 | 严重性 |
|------|--------|
| 特权容器 | 严重 |
| 敏感文件被修改（/etc/shadow） | 严重 |
| 二进制文件添加到系统路径 | 高 |
| 包管理器执行 | 高 |
| Root shell 活跃 | 中 |
| 可变根文件系统 | 中 |

## CLI 用法

```bash
python agent.py --container my-app-container
python agent.py --container abc123 --all
```
