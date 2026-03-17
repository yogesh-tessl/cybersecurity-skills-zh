# 标准参考：使用 Objection 进行 iOS 应用安全分析

## OWASP Mobile Top 10 2024 映射

| OWASP ID | 风险 | Objection 测试覆盖 |
|----------|------|---------------------------|
| M1 | 不当凭据使用 | Keychain 转储、内存字符串搜索硬编码凭据 |
| M3 | 不安全身份认证/授权 | Hook 认证方法、绕过生物认证检查 |
| M5 | 不安全通信 | SSL pinning 绕过、网络类 Hook |
| M7 | 二进制保护不足 | 越狱检测绕过、Frida 检测评估 |
| M8 | 安全配置错误 | Info.plist 审查、URL scheme 分析、ATS 配置 |
| M9 | 不安全数据存储 | NSUserDefaults 检查、SQLite 数据库访问、文件系统审查 |

## OWASP MASVS v2.0 控制映射

| MASVS 类别 | Objection 命令 | 评估领域 |
|----------------|-------------------|-----------------|
| MASVS-STORAGE | `ios keychain dump`, `ios nsuserdefaults get`, `sqlite connect` | Keychain、NSUserDefaults、数据库中的敏感数据 |
| MASVS-CRYPTO | `memory search`、Hook 加密框架调用 | 密钥存储、算法选择 |
| MASVS-AUTH | Hook LAContext、认证类 | 生物认证绕过、会话管理 |
| MASVS-NETWORK | `ios sslpinning disable`、Hook NSURLSession | 证书 Pinning、明文流量 |
| MASVS-PLATFORM | Hook URL scheme 处理程序、粘贴板监控 | 深度链接安全、剪贴板暴露 |
| MASVS-CODE | `memory list modules`、二进制检查 | 调试符号、框架分析 |
| MASVS-RESILIENCE | `ios jailbreak disable`、Frida 检测 Hook | 防篡改、反调试 |

## OWASP MASTG 测试用例

| 测试 ID | 描述 | Objection 方法 |
|---------|-------------|-------------------|
| MASTG-TEST-0053 | 测试本地存储中的敏感数据 | `ios keychain dump`、文件系统检查 |
| MASTG-TEST-0057 | 测试备份中的敏感数据 | 检查备份排除属性 |
| MASTG-TEST-0060 | 测试自定义 URL Scheme | Hook `application:openURL:options:` |
| MASTG-TEST-0063 | 测试日志中的敏感数据 | 通过 Hook 监控 NSLog 调用 |
| MASTG-TEST-0066 | 测试强制执行的应用传输安全（App Transport Security） | 检查 Info.plist ATS 配置 |

## Apple 平台安全要求

| 要求 | 评估方法 |
|-------------|-------------------|
| Keychain 访问控制 | 通过 Keychain 转储验证 kSecAttrAccessible 值 |
| 应用传输安全（App Transport Security） | 检查 Info.plist 中的 NSAllowsArbitraryLoads 例外 |
| 数据保护 API | 验证敏感文件的文件保护属性 |
| Secure Enclave 使用 | Hook SecKey 操作以检查生物认证保护的密钥 |
