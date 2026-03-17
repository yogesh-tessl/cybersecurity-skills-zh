# 标准参考：使用 NextDNS 实施零信任 DNS

## DNS 安全标准

### RFC 8484：基于 HTTPS 的 DNS 查询（DoH）
- 通过 HTTPS（端口 443）加密 DNS 查询
- 防止 DNS 窃听和操纵
- 浏览器和操作系统级别支持

### RFC 7858：基于传输层安全的 DNS（DoT）
- 通过 TLS（端口 853）加密 DNS 查询
- 专用端口支持网络级策略控制
- 支持 Android 9+、systemd-resolved、Unbound

### RFC 9250：基于专用 QUIC 连接的 DNS（DoQ）
- 比 DoH/DoT 延迟更低
- 无队头阻塞的多路复用查询
- NextDNS 和 Adguard 支持

### NIST SP 800-81-2：安全域名系统部署指南
- DNS 基础设施安全要求
- DNSSEC 验证建议
- DNS 监控和日志记录指南

## 零信任 DNS 标准

### Microsoft ZTDNS（Windows 11）
- 强制终端仅使用已批准的 DNS 解析器
- Windows 防火墙阻止流向未通过受保护 DNS 解析的域名的流量
- 与 Windows Defender 集成，提供终端保护

### CISA ZTMM - 网络支柱
- 零信任合规的 DNS 加密要求
- 提供可见性和分析的 DNS 监控
- DNS 过滤作为网络安全控制

## 合规映射

### NIST SP 800-53
- SC-20：安全名称/地址解析服务（权威源）
- SC-21：安全名称/地址解析服务（递归或缓存解析器）
- SC-22：名称/地址解析服务的架构和配置
- SI-4：信息系统监控（DNS 日志记录）

### CIS Controls v8
- 控制项 9.2：使用 DNS 过滤服务
- 控制项 9.3：维护并执行基于网络的 URL 过滤
- 控制项 13.3：部署网络入侵检测（DNS 监控）
