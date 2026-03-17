# 标准参考：Android 应用动态分析

## OWASP Mobile Top 10 2024 映射

| OWASP ID | 风险 | 动态分析覆盖 |
|----------|------|--------------------------|
| M1 | 凭据使用不当 | 运行时拦截凭据，转储 keystore |
| M3 | 不安全的认证/授权 | Hook 认证方法，观察令牌生成 |
| M5 | 不安全通信 | 监控网络调用，拦截解密后的数据包 |
| M7 | 二进制保护不足 | 测试 Root 检测、Frida 检测、篡改检查 |
| M8 | 安全配置错误 | 探索导出的组件，测试 IPC 端点 |
| M10 | 密码学不足 | Hook Cipher/MessageDigest 观察加密操作 |

## OWASP MASVS v2.0 控制项映射

| MASVS 类别 | 动态测试 | 方法 |
|----------------|-------------|--------|
| MASVS-STORAGE | 运行时数据提取 | 堆检查、内存搜索 |
| MASVS-CRYPTO | 算法观察 | Hook javax.crypto.Cipher |
| MASVS-AUTH | 认证流分析 | Hook 登录/令牌方法 |
| MASVS-NETWORK | 流量监控 | Hook OkHttp、HttpURLConnection |
| MASVS-PLATFORM | IPC 测试 | Drozer、Intent 模糊测试 |
| MASVS-RESILIENCE | 保护绕过 | Root/Frida/调试检测绕过 |

## OWASP MASTG 动态测试用例

| 测试 ID | 描述 | 工具 |
|---------|-------------|------|
| MASTG-TEST-0001 | 测试本地存储（运行时）| Objection、Frida |
| MASTG-TEST-0010 | 测试自定义 URL Scheme | Frida hooks、ADB |
| MASTG-TEST-0013 | 测试 WebView 安全性 | Hook WebView 方法 |
| MASTG-TEST-0029 | 测试 Root 检测 | Frida 绕过脚本 |
| MASTG-TEST-0038 | 测试反调试 | ptrace hooks、Frida 检测 |

## CWE 映射

| CWE ID | 标题 | 动态检测 |
|--------|-------|-------------------|
| CWE-312 | 明文存储 | 内存搜索明文密钥 |
| CWE-319 | 明文传输 | 网络方法 Hook |
| CWE-327 | 使用已破解的加密算法 | Cipher.getInstance() Hook |
| CWE-489 | 活跃调试代码 | 运行时调试标志检测 |
| CWE-693 | 保护机制失效 | Root/篡改检测绕过 |
