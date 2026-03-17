# 标准与参考资料 - Docker 守护进程加固

## CIS Docker Benchmark v1.6

### 第 2 节：Docker 守护进程配置

| 规则 | 描述 | 配置项 |
|------|-------------|--------|
| 2.1 | 以非 root 用户运行 Docker 守护进程 | rootless 模式 |
| 2.2 | 确保容器间网络流量受到限制 | icc: false |
| 2.3 | 确保日志级别设置为 info | log-level: info |
| 2.4 | 确保允许 Docker 修改 iptables | iptables: true |
| 2.5 | 确保不使用不安全的注册表 | 无 --insecure-registry |
| 2.6 | 确保不使用 aufs 存储驱动 | overlay2 驱动 |
| 2.7 | 确保为 Docker 守护进程配置 TLS 认证 | tlsverify: true |
| 2.8 | 确保适当配置默认 ulimit | 已设置 default-ulimits |
| 2.9 | 启用用户命名空间支持 | userns-remap: default |
| 2.10 | 确认默认 cgroup 使用 | cgroup-parent |
| 2.11 | 确保基础设备大小仅在必要时修改 | 默认 10G |
| 2.12 | 确保启用 Docker 客户端命令授权 | AuthZ 插件 |
| 2.13 | 确保配置集中远程日志 | log-driver |
| 2.14 | 确保限制容器获取新权限 | no-new-privileges |
| 2.15 | 确保启用实时恢复 | live-restore: true |
| 2.16 | 确保禁用用户态代理 | userland-proxy: false |
| 2.17 | 确保应用守护进程级别自定义 seccomp 配置文件 | seccomp-profile |

## NIST SP 800-190
- 第 4.1.4 节：容器镜像中的配置缺陷
- 第 5.1 节：镜像安全 - 内容信任执行
- 第 5.3 节：守护进程加固建议

## OWASP Docker 安全备忘单
- 规则 0：保持宿主机和 Docker 更新至最新版本
- 规则 1：不暴露 Docker 守护进程 socket
- 规则 2：设置非 root 用户
- 规则 3：限制 capabilities
- 规则 4：添加 no-new-privileges 标志
- 规则 5：禁用容器间通信
- 规则 6：使用 Linux 安全模块
- 规则 7：限制资源
- 规则 8：将文件系统和卷设为只读
- 规则 9：使用静态分析工具
- 规则 10：将日志级别设置为 info

## 合规映射

### PCI DSS v4.0
- 要求 2.2：为所有系统组件制定配置标准
- 要求 2.2.1：系统加固流程

### SOC 2
- CC6.1：逻辑和物理访问控制
- CC8.1：变更管理

### FedRAMP
- CM-6：配置设置
- CM-7：最小功能性
