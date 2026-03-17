# API 参考：执行 Android 应用动态分析

## 使用的库
- **frida**：用于运行时 Hook 和 SSL 固定检测的动态插桩
- **subprocess**：用于包管理、流量捕获、组件分析的 ADB 命令

## CLI 接口

```
python agent.py [--device <id>] packages
python agent.py [--device <id>] ssl --package <pkg>
python agent.py [--device <id>] components --package <pkg>
python agent.py [--device <id>] storage --package <pkg>
python agent.py [--device <id>] network [--duration 30]
```

## 核心函数

### `check_ssl_pinning(package_name, device_id)`
使用 Frida Hook TrustManagerImpl 和 OkHostnameVerifier 以检测 SSL 固定。

### `analyze_exported_components(package_name, device_id)`
运行 `dumpsys package` 枚举已导出的活动、服务、广播接收器、提供者。

### `check_data_storage(package_name, device_id)`
通过 `run-as` 检查 shared_prefs 和全局可读文件，以发现不安全存储。

### `capture_network_traffic(device_id, duration, output)`
在设备上运行 `tcpdump` 并通过 ADB 拉取 pcap 文件。

## Frida API 调用
- `frida.get_usb_device()` — 连接 USB 设备
- `device.spawn([package])` — 启动应用
- `session.create_script(js)` — 注入 JavaScript
- `script.on("message", callback)` — 接收 Hook 结果

## 依赖项
```
pip install frida frida-tools
# 必须安装 ADB 且设备已连接
```
