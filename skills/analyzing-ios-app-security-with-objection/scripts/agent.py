#!/usr/bin/env python3
"""使用 Objection/Frida 概念的 iOS 应用安全分析 Agent。

执行 iOS 应用的运行时安全评估，包括 SSL pinning 绕过、
Keychain 转储、文件系统检查和越狱检测绕过。
"""

import subprocess
import json
import os
import sys
import re


def run_objection(command, app_id=None, timeout=30):
    """对目标应用执行 Objection 命令。"""
    cmd = ["objection"]
    if app_id:
        cmd.extend(["-g", app_id])
    cmd.extend(["explore", "-c", command])
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.returncode
    except FileNotFoundError:
        return "objection 未安装（pip install objection）", 1
    except subprocess.TimeoutExpired:
        return "命令超时", 1


def run_frida(script_code, app_id, timeout=30):
    """对目标应用执行 Frida 脚本。"""
    cmd = ["frida", "-U", "-n", app_id, "-e", script_code]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return result.stdout, result.returncode
    except FileNotFoundError:
        return "frida 未安装（pip install frida-tools）", 1
    except subprocess.TimeoutExpired:
        return "命令超时", 1


def dump_keychain(app_id):
    """转储应用可访问的 Keychain 条目。"""
    return run_objection("ios keychain dump", app_id)


def dump_cookies(app_id):
    """转储应用存储的 HTTP cookies。"""
    return run_objection("ios cookies get", app_id)


def list_classes(app_id, filter_str=None):
    """列出应用中加载的 Objective-C 类。"""
    cmd = "ios hooking list classes"
    if filter_str:
        cmd += f" --include {filter_str}"
    return run_objection(cmd, app_id)


def check_ssl_pinning(app_id):
    """检查并绕过 SSL 证书 pinning。"""
    return run_objection("ios sslpinning disable", app_id)


def check_jailbreak_detection(app_id):
    """检查并绕过越狱检测。"""
    return run_objection("ios jailbreak disable", app_id)


def inspect_filesystem(app_id, path="/"):
    """检查应用的文件系统沙盒。"""
    return run_objection(f"ls {path}", app_id)


def dump_plist(app_id):
    """转储应用 plist 配置文件。"""
    return run_objection("ios plist cat Info.plist", app_id)


def check_pasteboard(app_id):
    """检查粘贴板/剪贴板中的敏感数据。"""
    return run_objection("ios pasteboard monitor", app_id)


def search_binary_strings(app_id, pattern):
    """在应用二进制中搜索字符串。"""
    return run_objection(f"memory search '{pattern}'", app_id)


OWASP_MOBILE_CHECKS = {
    "M1_Improper_Platform_Usage": {
        "checks": ["ios keychain dump", "ios plist cat Info.plist"],
        "description": "检查平台安全功能的滥用情况",
    },
    "M2_Insecure_Data_Storage": {
        "checks": ["ios keychain dump", "ios cookies get", "ios nsuserdefaults get"],
        "description": "检查不安全存储中的敏感数据",
    },
    "M3_Insecure_Communication": {
        "checks": ["ios sslpinning disable"],
        "description": "测试 SSL/TLS 实现和证书 pinning",
    },
    "M4_Insecure_Authentication": {
        "checks": ["ios hooking list classes --include Auth",
                    "ios hooking list classes --include Login"],
        "description": "分析认证机制",
    },
    "M5_Insufficient_Cryptography": {
        "checks": ["ios hooking list classes --include Crypto",
                    "ios hooking list classes --include AES"],
        "description": "审查加密实现",
    },
    "M8_Code_Tampering": {
        "checks": ["ios jailbreak disable"],
        "description": "测试运行时完整性和越狱检测",
    },
    "M9_Reverse_Engineering": {
        "checks": ["ios hooking list classes"],
        "description": "评估逆向工程保护",
    },
}


def run_owasp_assessment(app_id):
    """运行 OWASP Mobile Top 10 安全检查。"""
    results = {}
    for category, config in OWASP_MOBILE_CHECKS.items():
        category_results = {"description": config["description"], "findings": []}
        for check in config["checks"]:
            output, rc = run_objection(check, app_id)
            category_results["findings"].append({
                "command": check,
                "status": "success" if rc == 0 else "failed",
                "output_preview": output[:200] if output else "",
            })
        results[category] = category_results
    return results


FRIDA_SCRIPTS = {
    "ssl_pinning_bypass": """
ObjC.choose(ObjC.classes.NSURLSessionConfiguration, {
    onMatch: function(instance) {
        instance['- setTLSMinimumSupportedProtocol:'](0);
    }, onComplete: function() {}
});
""",
    "jailbreak_bypass": """
var paths = ['/Applications/Cydia.app', '/usr/sbin/sshd', '/etc/apt'];
Interceptor.attach(ObjC.classes.NSFileManager['- fileExistsAtPath:'].implementation, {
    onEnter: function(args) { this.path = ObjC.Object(args[2]).toString(); },
    onLeave: function(retval) {
        if (paths.some(p => this.path.includes(p))) retval.replace(0);
    }
});
""",
    "keychain_dump": """
var kSecClass = ObjC.classes.__NSDictionary.dictionaryWithObject_forKey_(
    ObjC.classes.__NSCFConstantString.alloc().initWithUTF8String_('genp'),
    ObjC.classes.__NSCFConstantString.alloc().initWithUTF8String_('class')
);
console.log('Keychain query prepared');
""",
}


def generate_report(app_id, assessment_results):
    """生成 iOS 安全评估报告。"""
    findings_count = sum(
        len(cat["findings"]) for cat in assessment_results.values()
    )
    return {
        "app_identifier": app_id,
        "assessment_framework": "OWASP Mobile Top 10",
        "categories_tested": len(assessment_results),
        "total_checks": findings_count,
        "results": assessment_results,
    }


if __name__ == "__main__":
    print("=" * 60)
    print("iOS 应用安全分析 Agent（Objection/Frida）")
    print("运行时分析、SSL 绕过、Keychain 转储、OWASP 检查")
    print("=" * 60)

    app_id = sys.argv[1] if len(sys.argv) > 1 else None

    if not app_id:
        print("\n[演示] 用法：python agent.py <app_bundle_id>")
        print("  例如：python agent.py com.example.app")
        print("\n可用检查项：")
        for category, config in OWASP_MOBILE_CHECKS.items():
            print(f"  {category}: {config['description']}")
        print("\n可用 Frida 脚本：")
        for name in FRIDA_SCRIPTS:
            print(f"  {name}")
        sys.exit(0)

    print(f"\n[*] 目标：{app_id}")
    print("[*] 正在运行 OWASP Mobile Top 10 评估...")

    results = run_owasp_assessment(app_id)
    report = generate_report(app_id, results)

    for category, data in results.items():
        status_counts = {"success": 0, "failed": 0}
        for f in data["findings"]:
            status_counts[f["status"]] += 1
        print(f"\n  [{category}] {data['description']}")
        print(f"    检查项：{status_counts['success']} 通过，{status_counts['failed']} 失败")

    print(f"\n{json.dumps(report, indent=2, default=str)}")
