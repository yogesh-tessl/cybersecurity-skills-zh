# 工作流程 - Docker 容器生产环境加固

## 工作流程 1：新容器加固流水线

```
[Dockerfile 创建] --> [Hadolint 检查] --> [构建镜像] --> [Dockle 扫描]
        |                      |                    |               |
        v                      v                    v               v
  使用多阶段构建        修复警告项           用摘要打标签      修复发现项
  使用非 root USER     不用 ADD，用 COPY    签名镜像          移除 setuid
  最小化基础镜像        固定版本号           推送至镜像仓库     删除不必要权限
        |                      |                    |               |
        +----------+-----------+--------------------+               |
                   |                                                |
                   v                                                v
          [Trivy 漏洞扫描] -----> [Docker Bench 评估]
                   |                                    |
                   v                                    v
          修复 HIGH/CRITICAL CVE              修复 CIS 不合规项
                   |                                    |
                   +------------------------------------+
                   |
                   v
          [使用加固后的运行时标志部署至生产环境]
                   |
                   v
          [使用 Falco 持续监控]
```

## 工作流程 2：现有容器修复

```
步骤 1：评估当前状态
  - 对宿主机运行 docker-bench-security
  - 对所有运行中的镜像运行 Trivy 扫描
  - 审计所有运行中以 root 用户运行的容器
  - 检查 daemon.json 配置

步骤 2：优先排序修复
  - 严重：特权容器、root 用户、暴露的 Docker Socket
  - 高：缺少 seccomp profile、无资源限制、权限升级
  - 中：缺少健康检查、无内容信任、过多开放端口
  - 低：缺少标签、审计规则、日志轮转

步骤 3：应用修复
  - 更新 Dockerfile 使用非 root 用户
  - 使用多阶段构建重新构建镜像
  - 更新 docker-compose 或编排器配置
  - 配置带 TLS 和安全选项的 daemon.json

步骤 4：验证
  - 重新运行 docker-bench-security
  - 确认评分提升
  - 记录剩余的已接受风险
```

## 工作流程 3：CI/CD 集成

```yaml
# GitHub Actions 加固流水线
name: Container Hardening Pipeline
on: [push]

jobs:
  lint-dockerfile:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hadolint/hadolint-action@v3.1.0
        with:
          dockerfile: Dockerfile

  build-and-scan:
    needs: lint-dockerfile
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Build image
        run: docker build -t myapp:${{ github.sha }} .

      - name: Dockle lint
        uses: erzz/dockle-action@v1
        with:
          image: myapp:${{ github.sha }}
          failure-threshold: WARN

      - name: Trivy scan
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: myapp:${{ github.sha }}
          format: table
          exit-code: 1
          severity: CRITICAL,HIGH

      - name: Sign image with Cosign
        if: github.ref == 'refs/heads/main'
        uses: sigstore/cosign-installer@v3
        run: cosign sign --yes myapp:${{ github.sha }}
```

## 工作流程 4：运行时加固检查清单

```
部署前：
  [ ] 镜像从最小化基础镜像（distroless/Alpine）构建
  [ ] Dockerfile 中指定了非 root USER
  [ ] 镜像层中无密钥信息
  [ ] 镜像已签名并验证
  [ ] 漏洞扫描显示无 CRITICAL/HIGH CVE
  [ ] Hadolint 和 Dockle 零错误通过

运行时配置：
  [ ] 启用 --read-only 标志
  [ ] --cap-drop ALL 并最小化 cap-add
  [ ] --security-opt no-new-privileges:true
  [ ] --security-opt seccomp=<profile>
  [ ] 设置 --memory 和 --cpus 限制
  [ ] 配置 --pids-limit
  [ ] --user 标志设置为非 root UID
  [ ] 仅对可写目录使用 --tmpfs
  [ ] 配置健康检查
  [ ] 设置重启策略（on-failure 并限制重试次数）

宿主机配置：
  [ ] Docker Daemon TLS 已启用
  [ ] 容器间通信已禁用（icc=false）
  [ ] 用户命名空间重映射已启用
  [ ] 已配置 Docker 二进制和目录的审计规则
  [ ] Docker Socket 未暴露给容器
```
