# API 参考：Docker Daemon 配置安全加固

## daemon.json 位置
- Linux：`/etc/docker/daemon.json`
- Windows：`C:\ProgramData\docker\config\daemon.json`

## 推荐的 daemon.json
```json
{
  "icc": false,
  "live-restore": true,
  "userland-proxy": false,
  "no-new-privileges": true,
  "userns-remap": "default",
  "log-driver": "json-file",
  "log-opts": {"max-size": "10m", "max-file": "3"},
  "tls": true,
  "tlsverify": true,
  "tlscacert": "/etc/docker/ca.pem",
  "tlscert": "/etc/docker/server-cert.pem",
  "tlskey": "/etc/docker/server-key.pem"
}
```

## CIS Docker Benchmark —— Daemon 设置

| CIS # | 配置项 | 建议 |
|-------|--------|------|
| 2.1 | `icc` | 设为 `false` |
| 2.2 | `live-restore` | 设为 `true` |
| 2.3 | `userland-proxy` | 设为 `false` |
| 2.4 | `no-new-privileges` | 设为 `true` |
| 2.6 | TLS | 启用并配置证书 |
| 2.8 | `userns-remap` | 设为 `default` |
| 2.12 | 日志 | 配置集中日志 |

## 文件权限检查

| 文件 | 权限 |
|------|------|
| `/etc/docker/daemon.json` | 644 |
| `/var/run/docker.sock` | 660 |
| `/etc/docker/certs.d/` | 444 |
| Docker 服务文件 | 644 |

## Docker Socket 安全

### 检查权限
```bash
ls -la /var/run/docker.sock
# srw-rw---- 1 root docker 0 ... /var/run/docker.sock
```

### 限制组访问
```bash
chmod 660 /var/run/docker.sock
chown root:docker /var/run/docker.sock
```

## 内容信任（镜像签名）

### 全局启用
```bash
export DOCKER_CONTENT_TRUST=1
```

### 在 daemon.json 中配置
```json
{"content-trust": {"mode": "enforced"}}
```

## Docker Info 命令
```bash
docker info --format '{{json .}}'
```

### 关键字段
| 字段 | 描述 |
|------|------|
| `SecurityOptions` | seccomp、apparmor、userns |
| `LiveRestoreEnabled` | 在线恢复状态 |
| `RegistryConfig.InsecureRegistryCIDRs` | 不安全的注册表 |
| `ServerVersion` | Docker 版本 |
