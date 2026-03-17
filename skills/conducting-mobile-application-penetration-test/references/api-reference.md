# 移动应用渗透测试 — API 参考

## 库与工具

| 工具 | 安装 | 用途 |
|------|------|------|
| apktool | `apt install apktool` | Android APK 反编译与重打包 |
| objection | `pip install objection` | 通过 Frida 进行运行时移动应用探测 |
| frida-tools | `pip install frida-tools` | 动态插桩框架 |
| jadx | 二进制下载 | APK 源码的 Java 反编译器 |
| MobSF | `docker pull opensecurity/mobile-security-framework-mobsf` | 自动化移动安全扫描器 |

## objection 关键命令

| 命令 | 描述 |
|------|------|
| `objection -g <pkg> explore` | 附加到运行中的应用 |
| `android sslpinning disable` | 绕过 SSL 证书固定 |
| `android root disable` | 绕过 root 检测 |
| `android hooking list activities` | 列出应用 Activity |
| `android keystore list` | 导出 Android Keystore 条目 |
| `android clipboard monitor` | 监控剪贴板内容 |

## Frida 脚本模式

| 模式 | 用途 |
|------|------|
| `Java.use("class").method.implementation` | Hook Java 方法 |
| `Interceptor.attach(addr, {onEnter, onLeave})` | Hook 原生函数 |
| `Java.choose("class", {onMatch, onComplete})` | 查找活跃实例 |

## OWASP 移动端十大漏洞检查

| ID | 漏洞 |
|----|------|
| M1 | 平台使用不当 |
| M2 | 不安全数据存储 |
| M3 | 不安全通信 |
| M4 | 不安全认证 |
| M5 | 密码学强度不足 |

## 外部参考资料

- [OWASP 移动安全测试指南](https://owasp.org/www-project-mobile-security-testing-guide/)
- [Frida 文档](https://frida.re/docs/home/)
- [objection Wiki](https://github.com/sensepost/objection/wiki)
- [apktool 文档](https://apktool.org/docs/install)
