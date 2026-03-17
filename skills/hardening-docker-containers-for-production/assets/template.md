# Docker 容器加固评估模板

## 项目信息

| 字段 | 值 |
|-------|-------|
| 应用名称 | |
| Docker 镜像 | |
| 基础镜像 | |
| 环境 | 开发 / 预发布 / 生产 |
| 评估日期 | |
| 评估人 | |

## 加固前检查清单

### Dockerfile 安全
- [ ] 使用最小基础镜像（distroless、Alpine、scratch）
- [ ] 使用带摘要的特定镜像标签（非 :latest）
- [ ] 已实施多阶段构建
- [ ] 存在非 root 用户的 USER 指令
- [ ] 使用 COPY 而非 ADD
- [ ] Dockerfile 或镜像层中不含密钥
- [ ] 存在 HEALTHCHECK 指令
- [ ] 已移除不必要的软件包
- [ ] 已移除 setuid/setgid 二进制文件

### 守护进程配置 (/etc/docker/daemon.json)
- [ ] icc 设置为 false
- [ ] TLS 认证已启用（tlsverify: true）
- [ ] live restore 已启用
- [ ] userland proxy 已禁用
- [ ] no-new-privileges 已启用
- [ ] 日志轮转已配置（max-size, max-file）
- [ ] 默认 ulimits 已配置
- [ ] Seccomp 配置文件已指定

### 运行时安全标志
- [ ] --read-only 已启用
- [ ] --cap-drop ALL 已应用
- [ ] 仅为所需能力设置最小 --cap-add
- [ ] --security-opt no-new-privileges:true
- [ ] --security-opt seccomp=<配置文件>
- [ ] --memory 限制已设置
- [ ] --cpus 限制已设置
- [ ] --pids-limit 已设置
- [ ] --user 设置为非 root 的 UID:GID
- [ ] 可写目录使用 --tmpfs
- [ ] --network 设置为自定义桥接网络（非 host）
- [ ] --restart on-failure 并设置最大重试次数

### 主机安全
- [ ] /var/lib/docker 使用独立分区
- [ ] Docker 组成员受限
- [ ] Docker 文件已配置审计规则
- [ ] Docker socket 未暴露给容器
- [ ] Content Trust 已启用（DOCKER_CONTENT_TRUST=1）

## 漏洞扫描结果

### Trivy 扫描
```
trivy image <image-name>
```

| 严重程度 | 数量 | 所需操作 |
|----------|-------|----------------|
| CRITICAL | | 立即修复 |
| HIGH | | 生产前修复 |
| MEDIUM | | 制定修复计划 |
| LOW | | 接受或修复 |

### Docker Bench 评分
```
docker run --rm docker/docker-bench-security
```

| 部分 | 评分 | 备注 |
|---------|-------|-------|
| 主机配置 | /10 | |
| 守护进程配置 | /10 | |
| 容器镜像 | /10 | |
| 容器运行时 | /10 | |
| Docker 安全操作 | /10 | |

## 风险接受

| 发现项 | 严重程度 | 理由 | 批准人 | 日期 |
|---------|----------|---------------|-------------|------|
| | | | | |

## 修复计划

| 优先级 | 发现项 | 操作 | 负责人 | 目标日期 | 状态 |
|----------|---------|--------|-------|-------------|--------|
| P1 | | | | | |
| P2 | | | | | |
| P3 | | | | | |

## 签署确认

| 角色 | 姓名 | 签名 | 日期 |
|------|------|-----------|------|
| 安全工程师 | | | |
| DevOps 负责人 | | | |
| 应用负责人 | | | |
