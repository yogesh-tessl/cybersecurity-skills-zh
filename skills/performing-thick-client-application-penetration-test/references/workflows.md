# 工作流程 — 厚客户端（Thick Client）应用程序渗透测试（Penetration Test）

## 攻击流程
```
应用程序二进制文件
    │
    ├── 静态分析（dnSpy/Ghidra/JD-GUI）
    │   ├── 硬编码凭据
    │   ├── 加密分析
    │   └── API 端点发现
    │
    ├── 动态分析（Procmon/Process Hacker）
    │   ├── 文件系统监控
    │   ├── 注册表访问追踪
    │   └── 内存检查
    │
    ├── 流量拦截（Burp/Fiddler/Echo Mirage）
    │   ├── API 安全测试
    │   ├── 证书固定（Certificate Pinning）绕过
    │   └── 身份验证令牌分析
    │
    └── 二进制利用
        ├── DLL 劫持
        ├── 内存操控
        └── 二进制补丁（Binary Patching）
```
