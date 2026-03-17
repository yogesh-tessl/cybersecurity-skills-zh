# API 参考：测试 Android Intent 漏洞

## Drozer 模块

| 模块 | 描述 |
|------|------|
| `app.package.attacksurface` | 枚举导出组件 |
| `app.activity.info` | 列出已导出 Activity |
| `app.service.info` | 列出已导出 Service |
| `app.broadcast.info` | 列出已导出广播接收器 |
| `app.provider.info` | 列出内容提供者 |
| `app.provider.query` | 查询内容提供者 URI |
| `scanner.provider.injection` | 测试 SQL 注入 |
| `scanner.provider.traversal` | 测试路径遍历 |
| `app.broadcast.send` | 发送广播 Intent |
| `app.activity.start` | 启动导出 Activity |

## ADB Intent 命令

| 命令 | 描述 |
|------|------|
| `adb shell am start -n <pkg>/<activity>` | 启动 Activity |
| `adb shell am broadcast -a <action>` | 发送广播 |
| `adb shell am startservice -n <pkg>/<svc>` | 启动 Service |
| `adb shell content query --uri <uri>` | 查询内容提供者 |
| `adb shell dumpsys package <pkg>` | 查看包信息 |

## 组件类型

| 类型 | 风险 | 测试方法 |
|------|------|---------|
| 导出 Activity | 认证绕过 | 无 Intent Filter 直接启动 |
| 内容提供者 | 数据泄露、SQL 注入 | 使用修改后的 URI 查询 |
| 广播接收器 | 伪造 Action | 发送精心构造的广播 |
| Service | 未授权操作 | 携带 Extra 参数绑定/启动 |
| PendingIntent | 劫持 | 检查 FLAG_MUTABLE |

## Python 库

| 库 | 版本 | 用途 |
|----|------|------|
| `subprocess` | 标准库 | 执行 adb/drozer CLI 命令 |
| `re` | 标准库 | 解析命令输出 |
| `json` | 标准库 | 生成报告 |

## 参考资料

- Drozer：https://github.com/WithSecureLabs/drozer
- OWASP MASTG：https://mas.owasp.org/MASTG/
- Android IPC：https://developer.android.com/guide/components/intents-filters
