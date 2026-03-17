# API 参考：使用 Objection 进行 iOS 应用安全分析

## Objection CLI

### 启动
```bash
objection -g com.example.app explore          # 附加到运行中的应用
objection -g com.example.app explore -s "command"  # 运行启动命令
objection patchipa --source app.ipa           # 向 IPA 注入 Frida gadget
```

### Keychain 与数据存储
```bash
ios keychain dump                    # 转储 Keychain 条目
ios keychain dump --json             # JSON 格式输出
ios cookies get                      # 列出 HTTP cookies
ios nsuserdefaults get               # 读取 NSUserDefaults
ios plist cat Info.plist             # 读取 plist 文件
```

### SSL Pinning
```bash
ios sslpinning disable               # 绕过 SSL pinning
ios sslpinning disable --quiet        # 静默模式
```

### 越狱检测
```bash
ios jailbreak disable                 # 绕过越狱检测
ios jailbreak simulate                # 模拟越狱设备
```

### Hooking
```bash
ios hooking list classes                        # 列出所有类
ios hooking list classes --include Auth          # 过滤类
ios hooking list class_methods ClassName         # 列出方法
ios hooking watch method "-[Class method]"       # 监控方法调用
ios hooking set return_value "-[Class isJB]" false  # 覆盖返回值
```

### 文件系统
```bash
ls /                                  # 列出应用沙盒根目录
ls /Documents                         # 列出 Documents 目录
file download /path/to/file local.out  # 下载文件
file upload local.file /remote/path    # 上传文件
```

### 内存
```bash
memory dump all dump.bin              # 转储所有内存
memory search "password"              # 搜索内存中的字符串
memory list modules                   # 列出已加载模块
memory list exports libModule.dylib   # 列出模块导出
```

## Frida CLI

### 语法
```bash
frida -U -n AppName                   # 按名称附加
frida -U -f com.app.id                # Spawn 并附加
frida -U -n AppName -l script.js      # 加载脚本
frida-ps -U                           # 列出运行中的进程
frida-ls-devices                      # 列出已连接设备
```

### 常用 Frida 脚本
```javascript
// Hook 方法并记录参数
ObjC.choose(ObjC.classes.ClassName, {
    onMatch: function(instance) {
        Interceptor.attach(instance['- methodName:'].implementation, {
            onEnter: function(args) {
                console.log('arg1:', ObjC.Object(args[2]));
            }
        });
    }, onComplete: function() {}
});
```

## OWASP Mobile Top 10（2024）

| ID | 类别 | Objection 检查方法 |
|----|----------|-----------------|
| M1 | 不当凭据使用 | `ios keychain dump` |
| M2 | 供应链安全不足 | 二进制分析 |
| M3 | 不安全身份认证 | Hook 认证类 |
| M4 | 输入/输出验证不足 | Hook 输入方法 |
| M5 | 不安全通信 | `ios sslpinning disable` |
| M6 | 隐私控制不足 | `ios nsuserdefaults get` |
| M7 | 二进制保护不足 | 检查 PIE、ARC、stack canary |
| M8 | 安全配置错误 | `ios plist cat Info.plist` |
| M9 | 不安全数据存储 | 文件系统 + Keychain 检查 |
| M10 | 加密不足 | Hook 加密类 |

## iOS 应用沙盒路径
| 路径 | 内容 |
|------|----------|
| `/Documents` | 用户生成的数据 |
| `/Library/Caches` | 缓存数据 |
| `/Library/Preferences` | Plist 设置 |
| `/tmp` | 临时文件 |
| `/Library/Cookies` | Cookie 存储 |
