# 工作流程 - Docker Daemon 配置加固

## 阶段 1：基线评估

```bash
# 检查当前 Docker Daemon 配置
docker info
docker system info --format '{{json .SecurityOptions}}'

# 检查现有 daemon.json
cat /etc/docker/daemon.json 2>/dev/null || echo "No daemon.json found"

# 运行 Docker Bench Security 建立基线
docker run --rm --net host --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc:/etc:ro \
  docker/docker-bench-security 2>&1 | tee docker-bench-baseline.txt
```

## 阶段 2：应用加固配置

### 步骤 1 - 备份当前配置
```bash
sudo cp /etc/docker/daemon.json /etc/docker/daemon.json.bak 2>/dev/null
```

### 步骤 2 - 部署加固后的 daemon.json
```bash
sudo tee /etc/docker/daemon.json <<'EOF'
{
  "icc": false,
  "userns-remap": "default",
  "no-new-privileges": true,
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "5"
  },
  "storage-driver": "overlay2",
  "live-restore": true,
  "userland-proxy": false,
  "default-ulimits": {
    "nofile": { "Name": "nofile", "Hard": 65536, "Soft": 32768 },
    "nproc": { "Name": "nproc", "Hard": 4096, "Soft": 2048 }
  },
  "experimental": false,
  "metrics-addr": "127.0.0.1:9323"
}
EOF
```

### 步骤 3 - 重启 Docker Daemon
```bash
sudo systemctl restart docker
sudo systemctl status docker
```

### 步骤 4 - 验证设置
```bash
docker info | grep -E "(Remap|ICC|Live Restore|Security)"
```

## 阶段 3：TLS 配置

```bash
# 生成证书（完整命令见 SKILL.md）
# 部署至 /etc/docker/tls/

# 在 daemon.json 中添加 TLS 配置
sudo jq '. + {
  "tls": true,
  "tlsverify": true,
  "tlscacert": "/etc/docker/tls/ca.pem",
  "tlscert": "/etc/docker/tls/server-cert.pem",
  "tlskey": "/etc/docker/tls/server-key.pem",
  "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]
}' /etc/docker/daemon.json | sudo tee /etc/docker/daemon.json.new
sudo mv /etc/docker/daemon.json.new /etc/docker/daemon.json

sudo systemctl restart docker
```

## 阶段 4：加固后验证

```bash
# 再次运行 Docker Bench
docker run --rm --net host --pid host \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v /etc:/etc:ro \
  docker/docker-bench-security 2>&1 | tee docker-bench-hardened.txt

# 对比结果
diff docker-bench-baseline.txt docker-bench-hardened.txt
```

## 阶段 5：持续监控

```bash
# 为 Docker 设置 auditd 规则
sudo auditctl -w /var/run/docker.sock -k docker
sudo auditctl -w /etc/docker -p wa -k docker-config
sudo auditctl -w /usr/bin/docker -k docker-binary
sudo auditctl -w /var/lib/docker -k docker-data

# 监控 Docker 指标
curl -s http://127.0.0.1:9323/metrics | head -20
```
