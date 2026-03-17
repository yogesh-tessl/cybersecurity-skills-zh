# 工作流程参考：容器镜像加固（Container Image Hardening）

## 加固流水线（Hardening Pipeline）

```
基础镜像选择
       │
       ▼
┌──────────────────┐
│ 多阶段构建        │
│ （构建层 + 生产层）│
└──────┬───────────┘
       │
       ▼
┌──────────────────┐
│ 移除软件包        │
│ + 设置用户/权限   │
└──────┬───────────┘
       │
       ▼
┌──────────────────┐
│ Trivy 扫描        │
│ + Hadolint        │
└──────┬───────────┘
       │
       ▼
┌──────────────────┐
│ CIS Benchmark    │
│ 验证              │
└──────────────────┘
```

## 基础镜像选择指南

| 基础镜像 | 大小 | 适用场景 | 包含软件包 |
|------------|------|----------|----------|
| scratch | 0 MB | 静态 Go/Rust 二进制文件 | 无 |
| distroless/static | 2 MB | 静态二进制 + CA 证书 | ca-certificates |
| distroless/base | 20 MB | 动态链接二进制文件 | glibc, libssl |
| alpine:3.19 | 7 MB | 通用最小化场景 | musl, busybox |
| debian:bookworm-slim | 80 MB | Debian 生态系统 | apt, glibc |
| ubuntu:24.04 | 78 MB | Ubuntu 生态系统 | apt, glibc |

## Dockerfile 加固检查清单

- [ ] 多阶段构建将构建层和运行层分离
- [ ] 已选择最小化基础镜像
- [ ] 包含非 root USER 指令
- [ ] 已定义 HEALTHCHECK 指令
- [ ] 基础镜像已通过摘要（digest）固定版本
- [ ] 使用 COPY 而非 ADD
- [ ] ENV 或 ARG 中无敏感信息
- [ ] 已清理软件包缓存（rm -rf /var/lib/apt/lists/*）
- [ ] 已移除不必要的软件包
- [ ] 已清除 setuid/setgid 位
- [ ] 已移除 Shell（如不需要）
