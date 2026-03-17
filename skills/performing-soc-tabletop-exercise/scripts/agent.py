#!/usr/bin/env python3
"""SOC 桌面推演管理 Agent，支持场景生成和评分。"""

import json
import datetime
import random
import hashlib


SCENARIO_TEMPLATES = {
    "ransomware": {
        "title": "勒索软件攻击场景",
        "phases": [
            {"time": "T+0", "inject": "文件服务器上检测到 Shadow Copy 删除",
             "questions": ["初步评估？", "查询哪些数据源？"]},
            {"time": "T+10", "inject": "7 台主机上文件被批量加密为 .locked 扩展名",
             "questions": ["严重等级分配？", "遏制措施？", "通知链？"]},
            {"time": "T+25", "inject": "发现勒索说明，数据外泄已确认",
             "questions": ["遏制策略顺序？", "高管通知计划？"]},
            {"time": "T+45", "inject": "CFO 要求访问以完成 SEC 申报，收到媒体询问",
             "questions": ["业务与安全的平衡？", "赎金支付建议？"]},
            {"time": "T+70", "inject": "取证揭示 5 天驻留时间，15GB PII 数据外泄",
             "questions": ["法规通知要求？", "执法机构介入？"]},
            {"time": "T+90", "inject": "恢复决策点，CEO 汇报在 30 分钟内",
             "questions": ["高管汇报内容？", "恢复时间线？"]},
        ],
    },
    "data_breach": {
        "title": "数据泄露/内部威胁场景",
        "phases": [
            {"time": "T+0", "inject": "DLP 告警：大量数据传输到个人云存储",
             "questions": ["初始分级步骤？", "需要哪些人介入？"]},
            {"time": "T+15", "inject": "被识别员工处于离职通知期，正在访问 HR 数据",
             "questions": ["遏制方法？", "法律考量？"]},
            {"time": "T+30", "inject": "证据显示 2 周内存在系统性数据收集",
             "questions": ["取证保全？", "HR 和法务协调？"]},
            {"time": "T+50", "inject": "确认外泄数据中包含客户 PII",
             "questions": ["违规通知时间线？", "法规要求？"]},
        ],
    },
    "supply_chain": {
        "title": "供应链攻击（Supply Chain Compromise）场景",
        "phases": [
            {"time": "T+0", "inject": "供应商软件更新包含后门，CISA 发布安全公告",
             "questions": ["影响评估范围？", "供应商沟通？"]},
            {"time": "T+15", "inject": "受影响软件已部署在 40% 的终端上",
             "questions": ["隔离策略？", "业务连续性？"]},
            {"time": "T+35", "inject": "12 台主机上检测到 C2 信标通信",
             "questions": ["遏制优先级顺序？", "证据保全？"]},
            {"time": "T+55", "inject": "攻击者通过被入侵的 Agent 访问了域控制器",
             "questions": ["凭据重置计划？", "恢复顺序？"]},
        ],
    },
}

EVALUATION_CRITERIA = {
    "detection_and_triage": {"weight": 25, "max_score": 100},
    "containment_decision": {"weight": 25, "max_score": 100},
    "communication": {"weight": 25, "max_score": 100},
    "business_continuity": {"weight": 25, "max_score": 100},
}


def generate_exercise_id():
    now = datetime.datetime.now()
    quarter = (now.month - 1) // 3 + 1
    return f"TTX-{now.year}-Q{quarter}"


def create_exercise(scenario_type, participants, duration_hours=3):
    if scenario_type not in SCENARIO_TEMPLATES:
        raise ValueError(f"未知场景：{scenario_type}。请从以下选择：{list(SCENARIO_TEMPLATES)}")
    template = SCENARIO_TEMPLATES[scenario_type]
    exercise = {
        "exercise_id": generate_exercise_id(),
        "title": template["title"],
        "date": datetime.datetime.now().isoformat(),
        "duration_hours": duration_hours,
        "classification": "TLP:AMBER",
        "participants": participants,
        "phases": template["phases"],
        "objectives": [
            "测试检测和分级能力",
            "验证升级流程",
            "评估跨职能沟通",
            "评估遏制决策能力",
            "测试恢复流程",
        ],
    }
    return exercise


def score_response(category, score):
    if category not in EVALUATION_CRITERIA:
        raise ValueError(f"未知类别：{category}")
    criteria = EVALUATION_CRITERIA[category]
    clamped = max(0, min(score, criteria["max_score"]))
    if clamped >= 85:
        rating = "优秀"
    elif clamped >= 70:
        rating = "良好"
    elif clamped >= 55:
        rating = "合格"
    else:
        rating = "需要改进"
    return {"category": category, "score": clamped, "rating": rating, "weight": criteria["weight"]}


def calculate_overall_score(scores):
    total_weighted = sum(s["score"] * s["weight"] for s in scores)
    total_weight = sum(s["weight"] for s in scores)
    return round(total_weighted / total_weight, 1) if total_weight > 0 else 0


def generate_after_action_report(exercise, scores, gaps, strengths):
    overall = calculate_overall_score(scores)
    if overall >= 85:
        overall_rating = "优秀"
    elif overall >= 70:
        overall_rating = "良好"
    elif overall >= 55:
        overall_rating = "合格"
    else:
        overall_rating = "需要改进"
    report = {
        "exercise_id": exercise["exercise_id"],
        "title": exercise["title"],
        "date": exercise["date"],
        "participants": len(exercise["participants"]),
        "duration_hours": exercise["duration_hours"],
        "scores": {s["category"]: f"{s['score']}/100 ({s['rating']})" for s in scores},
        "overall_score": f"{overall}/100 ({overall_rating})",
        "strengths": strengths,
        "gaps": gaps,
        "next_exercise": f"TTX-{datetime.datetime.now().year}-Q{((datetime.datetime.now().month - 1) // 3 + 2) % 4 + 1}",
    }
    return report


def print_exercise_summary(exercise):
    print(f"桌面推演：{exercise['title']}")
    print("=" * 50)
    print(f"ID：           {exercise['exercise_id']}")
    print(f"日期：         {exercise['date']}")
    print(f"持续时间：     {exercise['duration_hours']} 小时")
    print(f"参与者：       {len(exercise['participants'])} 人")
    print(f"分类：         {exercise['classification']}")
    print(f"\n阶段（{len(exercise['phases'])} 个注入）：")
    for i, phase in enumerate(exercise["phases"], 1):
        print(f"  注入 {i} [{phase['time']}]: {phase['inject']}")
        for q in phase["questions"]:
            print(f"    - {q}")


def print_report(report):
    print(f"\n事后行动报告 - {report['exercise_id']}")
    print("=" * 50)
    print(f"总体评分：{report['overall_score']}")
    for cat, score in report["scores"].items():
        print(f"  {cat}: {score}")
    print(f"\n优势：{len(report['strengths'])} 项")
    for s in report["strengths"]:
        print(f"  [+] {s}")
    print(f"\n差距：{len(report['gaps'])} 项")
    for g in report["gaps"]:
        print(f"  [-] {g['finding']} (风险：{g['risk']}，负责人：{g['owner']})")


if __name__ == "__main__":
    participants = [
        {"role": "SOC Tier 1 Analyst", "count": 2},
        {"role": "SOC Tier 2 Analyst", "count": 2},
        {"role": "SOC Manager", "count": 1},
        {"role": "IT Operations Lead", "count": 1},
        {"role": "CISO", "count": 1},
        {"role": "Legal Counsel", "count": 1},
        {"role": "Communications Lead", "count": 1},
    ]
    exercise = create_exercise("ransomware", participants)
    print_exercise_summary(exercise)
    scores = [
        score_response("detection_and_triage", 85),
        score_response("containment_decision", 80),
        score_response("communication", 60),
        score_response("business_continuity", 65),
    ]
    gaps = [
        {"finding": "无非工作时间通知 CISO 的书面流程", "risk": "高危", "owner": "SOC Manager"},
        {"finding": "备份恢复 6 个月未测试", "risk": "严重", "owner": "IT Ops Lead"},
    ]
    strengths = [
        "勒索软件指标立即被正确识别",
        "EDR 隔离流程掌握良好",
    ]
    report = generate_after_action_report(exercise, scores, gaps, strengths)
    print_report(report)
