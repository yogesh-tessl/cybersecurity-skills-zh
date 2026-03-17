#!/usr/bin/env python3
"""Windows ShellBag 取证痕迹分析 Agent。

解析 ShellBag 注册表取证痕迹，重建文件夹访问历史、
目录浏览模式及已访问网络共享的证据。
"""

import os
import sys
import json
import struct
import hashlib
import datetime
from collections import defaultdict

try:
    import Registry
    HAS_REGISTRY = True
except ImportError:
    try:
        from regipy.registry import RegistryHive
        HAS_REGIPY = True
        HAS_REGISTRY = False
    except ImportError:
        HAS_REGISTRY = False
        HAS_REGIPY = False


SHELLBAG_PATHS = {
    'ntuser': [
        'Software\Microsoft\Windows\Shell\BagMRU',
        'Software\Microsoft\Windows\Shell\Bags',
        'Software\Microsoft\Windows\ShellNoRoam\BagMRU',
        'Software\Microsoft\Windows\ShellNoRoam\Bags',
    ],
    'usrclass': [
        'Local Settings\Software\Microsoft\Windows\Shell\BagMRU',
        'Local Settings\Software\Microsoft\Windows\Shell\Bags',
    ],
}


def filetime_to_datetime(filetime):
    if not filetime or filetime == 0:
        return None
    try:
        epoch = datetime.datetime(1601, 1, 1)
        delta = datetime.timedelta(microseconds=filetime // 10)
        return (epoch + delta).isoformat() + 'Z'
    except (OverflowError, OSError):
        return None


def parse_shell_item(data):
    if len(data) < 2:
        return None
    item_size = struct.unpack_from('<H', data, 0)[0]
    if item_size < 2 or item_size > len(data):
        return None
    item_type = data[2] if len(data) > 2 else 0
    result = {'size': item_size, 'type': hex(item_type)}

    if item_type == 0x1F:
        result['class'] = '根文件夹（GUID）'
        if len(data) >= 18:
            guid = data[4:20].hex()
            result['guid'] = guid
    elif item_type in (0x31, 0x32, 0x35):
        result['class'] = '文件条目'
        if len(data) > 14:
            file_size = struct.unpack_from('<I', data, 4)[0]
            result['file_size'] = file_size
            name_offset = 14
            if name_offset < len(data):
                name_end = data.find(b' ', name_offset)
                if name_end > name_offset:
                    result['short_name'] = data[name_offset:name_end].decode('ascii', errors='replace')
    elif item_type in (0x41, 0x42, 0x46, 0x47):
        result['class'] = '网络位置'
        if len(data) > 5:
            name_start = 5
            name_end = data.find(b' ', name_start)
            if name_end > name_start:
                result['network_path'] = data[name_start:name_end].decode('ascii', errors='replace')
    elif item_type == 0x71:
        result['class'] = '控制面板'
    else:
        result['class'] = '未知'

    return result


def parse_bagmru_value(data):
    items = []
    offset = 0
    while offset < len(data) - 2:
        item_size = struct.unpack_from('<H', data, offset)[0]
        if item_size == 0:
            break
        item_data = data[offset:offset + item_size]
        parsed = parse_shell_item(item_data)
        if parsed:
            items.append(parsed)
        offset += item_size
    return items


def analyze_shellbags_regipy(hive_path):
    if not HAS_REGIPY:
        return []
    hive = RegistryHive(hive_path)
    results = []
    for path_group in SHELLBAG_PATHS.values():
        for reg_path in path_group:
            try:
                key = hive.get_key(reg_path)
                if key:
                    for value in key.iter_values():
                        if isinstance(value.value, bytes):
                            items = parse_bagmru_value(value.value)
                            for item in items:
                                item['registry_path'] = reg_path
                                item['value_name'] = value.name
                                results.append(item)
            except Exception:
                continue
    return results


def detect_suspicious_paths(shellbag_entries):
    findings = []
    suspicious_indicators = [
        ('\\', 'UNC 路径访问（网络共享）'),
        ('temp', '临时目录访问'),
        ('appdata', 'AppData 目录（持久化位置）'),
        ('recycle', '回收站访问'),
        ('usb', 'USB 设备路径'),
        ('removable', '可移动介质'),
        ('.tor', 'Tor 浏览器目录'),
        ('sysinternals', 'Sysinternals 工具目录'),
        ('mimikatz', 'Mimikatz 工具目录'),
        ('powershell', 'PowerShell 目录'),
    ]
    for entry in shellbag_entries:
        path = (entry.get('short_name', '') + ' ' + entry.get('network_path', '')).lower()
        for pattern, description in suspicious_indicators:
            if pattern in path:
                findings.append({
                    'type': 'suspicious_path',
                    'path': entry.get('short_name', entry.get('network_path', '')),
                    'indicator': description,
                    'severity': 'HIGH' if 'mimikatz' in pattern else 'MEDIUM',
                })
                break
    return findings


if __name__ == '__main__':
    print('=' * 60)
    print('Windows ShellBag 取证痕迹分析 Agent')
    print('注册表解析、文件夹历史、网络共享检测')
    print('=' * 60)

    target = sys.argv[1] if len(sys.argv) > 1 else None
    if not target or not os.path.exists(target):
        print('\n[演示] 用法：python agent.py <NTUSER.DAT|UsrClass.dat>')
        print(f'  regipy 可用：{HAS_REGIPY if not HAS_REGISTRY else False}')
        print(f'  python-registry 可用：{HAS_REGISTRY}')
        sys.exit(0)

    print(f'\n[*] 正在分析：{target}')
    entries = analyze_shellbags_regipy(target)
    print(f'[*] ShellBag 条目数：{len(entries)}')

    print('\n--- 文件夹访问历史 ---')
    for e in entries[:20]:
        name = e.get('short_name', e.get('network_path', e.get('guid', '?')))
        print(f'  [{e["class"]:20s}] {name}')

    findings = detect_suspicious_paths(entries)
    print(f'\n--- 可疑路径（{len(findings)} 条）---')
    for f in findings[:10]:
        print(f'  [{f["severity"]}] {f["indicator"]}: {f["path"]}')
