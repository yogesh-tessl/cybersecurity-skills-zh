# API 参考：Docker 容器安全加固

## Docker CLI

### 列出容器
```bash
docker ps --format '{{json .}}'
```

### 检查容器
```bash
docker inspect <container_id>
```

### 关键检查字段
| 路径 | 描述 |
|------|------|
| `.HostConfig.Privileged` | 特权模式 |
| `.HostConfig.NetworkMode` | 网络命名空间 |
| `.HostConfig.CapAdd` | 已添加能力 |
| `.HostConfig.ReadonlyRootfs` | 只读文件系统 |
| `.HostConfig.Memory` | 内存限制（字节） |
| `.Config.User` | 容器用户 |

## CIS Docker Benchmark 检查

| 检查项 | 描述 | 严重性 |
|--------|------|--------|
| 4.1 | 非 root 用户 | HIGH |
| 5.3 | 限制能力 | HIGH |
| 5.4 | 无特权容器 | CRITICAL |
| 5.5 | 无敏感宿主机挂载 | HIGH |
| 5.10 | 无宿主机网络 | HIGH |
| 5.12 | 只读根文件系统 | MEDIUM |
| 5.13 | 已设置 CPU 限制 | LOW |
| 5.14 | 已设置内存限制 | MEDIUM |

## 安全 Dockerfile 实践

### 非 root 用户
```dockerfile
FROM alpine:3.18
RUN adduser -D appuser
USER appuser
```

### 只读文件系统
```bash
docker run --read-only --tmpfs /tmp:rw,noexec,nosuid myimage
```

### 删除能力
```bash
docker run --cap-drop ALL --cap-add NET_BIND_SERVICE myimage
```

### 资源限制
```bash
docker run --memory=512m --cpus=1.0 myimage
```

## Docker Bench Security

### 运行审计
```bash
docker run --rm --net host --pid host --userns host \
    --cap-add audit_control \
    -v /var/lib:/var/lib \
    -v /var/run/docker.sock:/var/run/docker.sock \
    -v /etc:/etc \
    docker/docker-bench-security
```

## Seccomp 和 AppArmor

### 自定义 Seccomp 配置文件
```bash
docker run --security-opt seccomp=profile.json myimage
```

### AppArmor 配置文件
```bash
docker run --security-opt apparmor=docker-default myimage
```
