# API 参考：使用 Kubesec 扫描 Kubernetes 清单

## Kubesec CLI 命令

| 命令 | 描述 |
|---------|-------------|
| `kubesec scan <file>` | 扫描清单文件 |
| `kubesec scan -o json <file>` | JSON 格式输出 |
| `kubesec http --port 8080` | 启动本地 API 服务器 |
| `kubesec version` | 显示版本信息 |

## Kubesec HTTP API

| 方法 | 端点 | 描述 |
|--------|----------|-------------|
| POST | `https://v2.kubesec.io/scan` | 公共扫描 API |
| POST | `http://localhost:8080/scan` | 本地扫描 API |

## 严重检查（负分）

| 检查项 | 选择器 | 风险 |
|-------|----------|------|
| 特权模式 | `securityContext.privileged == true` | 完整宿主机访问 |
| HostPID | `spec.hostPID == true` | 进程命名空间逃逸 |
| HostNetwork | `spec.hostNetwork == true` | 网络命名空间逃逸 |
| SYS_ADMIN | `capabilities.add contains SYS_ADMIN` | 接近 root 的能力 |

## 最佳实践检查（正分）

| 检查项 | 分值 | 描述 |
|-------|--------|-------------|
| ReadOnlyRootFilesystem | +1 | 防止文件系统写入 |
| RunAsNonRoot | +1 | 非 root 执行 |
| RunAsUser > 10000 | +1 | 高 UID |
| LimitsCPU | +1 | 已设置 CPU 限制 |
| LimitsMemory | +1 | 已设置内存限制 |
| ServiceAccountName | +3 | 显式服务账户 |
| AppArmor 注解 | +3 | MAC 执行 |
| Seccomp 配置文件 | +4 | 系统调用过滤 |

## Python 库

| 库 | 版本 | 用途 |
|---------|---------|---------|
| `subprocess` | 标准库 | 执行 kubesec CLI |
| `requests` | >=2.28 | HTTP API 回退 |
| `json` | 标准库 | 解析扫描结果 |

## 参考资料

- Kubesec GitHub：https://github.com/controlplaneio/kubesec
- Kubesec 在线扫描：https://kubesec.io/
- CIS Kubernetes Benchmark：https://www.cisecurity.org/benchmark/kubernetes
