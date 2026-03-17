# API 参考：移动应用渗透测试代理

## 概述

针对 Android 移动应用测试 OWASP MASTG 漏洞：不安全存储、硬编码 Secret、Manifest 错误配置、证书固定绕过和 API 授权缺陷。仅适用于授权测试。

## 依赖

| 包 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | API 和证书固定测试 |
| apktool | >=2.7 | APK 反编译（子进程） |
| adb | - | Android 设备交互（子进程） |

## CLI 用法

```bash
python agent.py --apk target.apk --manifest AndroidManifest.xml \
  --api-url https://api.target.com --auth-token <jwt> --output report.json
```

## 关键函数

### `decompile_apk(apk_path, output_dir)`
使用 apktool 反编译 APK，用于 smali 代码和资源的静态分析。

### `extract_strings_from_apk(apk_path)`
从 APK 二进制文件中提取硬编码的敏感字符串（API 密钥、密码、令牌、URL）。

### `check_android_manifest(manifest_path)`
分析 AndroidManifest.xml 中的 debuggable、allowBackup、导出组件和明文流量设置。

### `test_certificate_pinning(target_url)`
测试 API 连接是否能通过代理成功（表明缺少证书固定）。

### `check_insecure_storage_adb()`
通过 adb shell 检查 shared_prefs、数据库和外部存储中的敏感数据。

### `test_api_endpoints(base_url, endpoints, auth_token)`
通过比较已认证与未认证响应，测试 API 端点是否存在授权绕过。

### `check_root_detection(package_name)`
检查应用包中的 root 检测库指标（RootBeer、SafetyNet）。

## OWASP MASTG 覆盖范围

| 类别 | 测试 | 函数 |
|------|------|------|
| MASVS-STORAGE | 不安全数据存储 | `check_insecure_storage_adb` |
| MASVS-STORAGE | 硬编码凭证 | `extract_strings_from_apk` |
| MASVS-NETWORK | 证书固定 | `test_certificate_pinning` |
| MASVS-NETWORK | 明文流量 | `check_android_manifest` |
| MASVS-AUTH | API 授权 | `test_api_endpoints` |
| MASVS-RESILIENCE | Root 检测 | `check_root_detection` |
