# Docker 守护进程加固检查清单

## 加固前准备

- [ ] 记录当前 daemon.json 配置
- [ ] 运行 Docker Bench Security 基线
- [ ] 识别可能受影响的运行中容器
- [ ] 安排维护窗口
- [ ] 备份现有 /etc/docker/daemon.json

## CIS Docker Benchmark v1.6 - 守护进程检查项

### 严重
- [ ] 2.2 - 禁用容器间通信（`"icc": false`）
- [ ] 2.9 - 启用用户命名空间重映射（`"userns-remap": "default"`）
- [ ] 2.14 - 限制新权限（`"no-new-privileges": true`）
- [ ] 2.7 - 配置 TLS 认证（如需远程访问）

### 高危
- [ ] 2.6 - 使用 overlay2 存储驱动
- [ ] 2.16 - 禁用 userland proxy
- [ ] 2.13 - 配置集中化日志
- [ ] 2.8 - 设置默认 ulimits
- [ ] 2.17 - 应用自定义 seccomp 配置文件

### 中危
- [ ] 2.15 - 启用 live restore
- [ ] 2.1 - 考虑 rootless 模式
- [ ] Docker socket 权限设置为 660

## 加固后验证

- [ ] Docker 守护进程重启成功
- [ ] 所有容器正常启动
- [ ] Docker Bench 评分提升
- [ ] TLS 连接正常（如已配置）
- [ ] 监控端点可访问
- [ ] 日志轮转正常运行

## 推荐 daemon.json

```json
{
  "icc": false,
  "userns-remap": "default",
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "5" },
  "storage-driver": "overlay2",
  "live-restore": true,
  "userland-proxy": false,
  "experimental": false
}
```

## 回滚计划

1. 停止 Docker 守护进程：`sudo systemctl stop docker`
2. 恢复备份：`sudo cp /etc/docker/daemon.json.bak /etc/docker/daemon.json`
3. 启动 Docker 守护进程：`sudo systemctl start docker`
4. 验证容器：`docker ps`
