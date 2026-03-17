# API 参考：设备态势评估 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| （仅标准库）| Python 3.8+ | 平台检测，操作系统安全检查的 subprocess |

## CLI 用法

```bash
python scripts/agent.py --output-dir /reports/ --output device_posture.json
```

## 函数

### `check_os_version() -> dict`
使用 `platform.system()`、`platform.version()` 进行操作系统识别。

### `check_disk_encryption() -> dict`
Windows：`manage-bde -status C:`（BitLocker）。macOS：`fdesetup status`（FileVault）。Linux：`lsblk` 检查 LUKS。

### `check_firewall_status() -> dict`
Windows：`netsh advfirewall show allprofiles state`。Linux：`ufw status`。

### `check_antivirus() -> dict`
Windows：PowerShell `Get-MpComputerStatus` 检查 Defender 实时保护。

### `check_screen_lock() -> dict`
Windows：检查注册表 `InactivityTimeoutSecs`。

### `compute_posture_score(checks) -> dict`
加权评分：加密（25）、防火墙（20）、AV（25）、屏幕锁（15）、操作系统（15）。返回 COMPLIANT/PARTIAL/NON_COMPLIANT。

## 态势检查项

| 检查项 | 权重 | 工具 |
|--------|------|------|
| 磁盘加密 | 25 | BitLocker/FileVault/LUKS |
| 防火墙 | 20 | Windows 防火墙/UFW |
| 防病毒/EDR | 25 | Defender/端点 Agent |
| 屏幕锁 | 15 | 操作系统策略 |
| 操作系统受支持 | 15 | 平台检测 |

## 输出结构

```json
{
  "hostname": "WORKSTATION-01",
  "posture": {"score": 85, "compliance": "COMPLIANT"},
  "recommendations": ["Enable disk encryption"]
}
```
