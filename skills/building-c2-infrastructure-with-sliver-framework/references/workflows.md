# 工作流程 - Sliver C2 基础设施

## 基础设施部署工作流程

```
1. 规划阶段
   ├── 定义交战范围和授权目标
   ├── 为团队服务器和重定向器选择云服务提供商
   ├── 为 C2 通道注册域名（优先选择已分类域名）
   └── 获取 SSL 证书（Let's Encrypt 或购买）

2. 团队服务器（Team Server）搭建
   ├── 部署具有加固操作系统配置的 VPS
   ├── 安装 Sliver 服务端守护进程
   ├── 配置防火墙规则（仅限重定向器 IP 访问）
   └── 为团队成员生成操作员配置文件

3. 重定向器（Redirector）层
   ├── 在不同地区部署 2 个以上重定向器 VPS
   ├── 在每个重定向器上配置 NGINX 反向代理
   ├── 实施 Apache mod_rewrite 规则进行流量过滤
   └── 可选择添加 Cloudflare CDN 层

4. 监听器（Listener）配置
   ├── HTTPS 监听器（主要）使用有效 SSL 证书
   ├── DNS 监听器（备用）用于受限网络
   ├── mTLS 监听器（高安全会话）
   └── WireGuard 监听器（隧道访问）

5. 植入体（Implant）生成
   ├── 为各操作系统生成 Beacon（Windows、Linux、macOS）
   ├── 配置回调间隔和抖动（Jitter）
   ├── 通过重定向器链测试植入体连通性
   └── 验证植入体对目标 AV/EDR 的规避效果

6. 作战使用
   ├── 通过初始访问向量部署植入体到目标
   ├── 通过重定向器基础设施建立 C2 会话
   ├── 执行后渗透任务
   └── 在整个交战过程中保持作战安全（OPSEC）
```

## 故障转移与弹性工作流程

```
主 C2 路径：
  目标 → 重定向器 A → 团队服务器（HTTPS/443）

故障转移路径 1：
  目标 → 重定向器 B → 团队服务器（HTTPS/8443）

故障转移路径 2：
  目标 → DNS 解析器 → 团队服务器（DNS/53）

紧急路径：
  目标 → WireGuard 隧道 → 团队服务器（UDP/51820）
```

## 多操作员工作流程

```
1. 团队负责人生成操作员配置：
   sliver-server > new-operator --name <operator> --lhost <server-ip>

2. 通过安全渠道将 .cfg 文件分发给各操作员

3. 操作员使用 Sliver 客户端连接：
   sliver-client import <operator-config.cfg>

4. 所有操作员共享对 Beacon 和会话的访问权限
5. 按操作员约定植入体命名规范
```
