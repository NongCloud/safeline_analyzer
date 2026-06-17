"""AI 分析报告模板 - 飞书卡片格式

模板内容：
1. 概要统计
2. AI 深度评估摘要
3. 应用风险排名
4. 攻击者画像
5. WAF 失效根因
6. AI 应急响应建议
"""
from .common import _common_data


def build_ai_card(unique, passthrough, bypass_data, pure_bypass,
                  analyzed, start_time, end_time, cfg, waf_stats,
                  total_filtered=0, waf_result=None):
    """AI 分析报告模板 — 飞书卡片格式

    Args:
        unique: 异常事件列表（已排序去重）
        passthrough: deny穿透IP
        bypass_data: 绕过IP数据
        pure_bypass: 纯绕过IP
        analyzed: 规则引擎分析结果
        start_time/end_time: 分析时间范围
        cfg: 配置字典
        waf_stats: WAF拦截统计
        total_filtered: 被过滤掉的条目数

    Returns:
        飞书交互卡片 JSON 字典
    """
    d = _common_data(unique, passthrough, bypass_data, pure_bypass,
                     analyzed, start_time, end_time, cfg, waf_stats)

    elements = []

    org = (cfg or {}).get("REPORT_ORG", "某某集团")
    title_ai = (cfg or {}).get("REPORT_TITLE_AI", "雷池WAF+AI安全分析")
    # 1. 概要
    summary = (
        f"**{org} {title_ai}**\n"
        f"分析时间: {d['time_str']}\n"
        f"生成时间: {d['now']}\n"
        f"AI 分析模式: **已启用**\n\n"
        f"🚨 异常事件: **{len(unique)}** 个（原始{len(unique)+total_filtered}个，已过滤{total_filtered}条低危/误报）\n"
        f"🔴 严重: **{d['total_critical']}**  🟠 高危: **{d['total_high']}**\n"
        f"deny穿透IP={len(passthrough)} | 绕过IP={len(bypass_data)} | 纯绕过={len(pure_bypass)}\n"
        f"受影响应用: {len(d['apps'])} 个\n"
    )
    if waf_stats:
        summary += (
            f"\n📊 WAF 拦截成功率: **{waf_stats['success_rate']}%** "
            f"(Safeline deny={waf_stats['deny_count']}, "
            f"Nginx 2xx={waf_stats['success_2xx']}, "
            f"攻击总量={waf_stats['total']})\n"
        )
    elements.append({"tag": "markdown", "content": summary})

    # 2. AI 深度评估摘要
    ai_items = [a for a in unique if a.get("ai_assessment")]
    non_ai_items = [a for a in unique if not a.get("ai_assessment")]

    if ai_items:
        ai_summary = "**🤖 AI 深度评估**\n\n"
        for a in ai_items[:20]:
            risk_emoji = "🔴" if a.get("risk") == "critical" else "🟠"
            ai_summary += f"{risk_emoji} **{a['ip']}** [{a['app']}]\n"
            ai_summary += f"   风险等级: **{a.get('risk', 'high').upper()}**\n"
            ai_summary += f"   AI评估: {a.get('ai_assessment', '')}\n"
            if a.get('ai_suggestions'):
                ai_summary += f"   建议:\n"
                for s in a['ai_suggestions'][:3]:
                    ai_summary += f"     • {s}\n"
            ai_summary += "\n"
        elements.append({"tag": "markdown", "content": ai_summary})

    # 3. 应用风险排名
    if d["sorted_apps"]:
        app_section = "**应用风险排名**\n\n"
        for app_name, info in d["sorted_apps"][:5]:
            risk_emoji = "🔴" if info["critical"] > 0 else "🟠" if info["high"] > 0 else "⚪"
            app_section += f"{risk_emoji} **{app_name}** ({info['count']}个异常)\n"
            app_section += f"   攻击IP ({len(info['ips'])}): {', '.join(list(info['ips'])[:3])}\n"
            urls = list(info['urls'])[:3]
            if urls:
                app_section += f"   目标URL ({len(info['urls'])}): {' '.join(urls)}\n"
            atypes = list(info['types'])[:5]
            if atypes:
                app_section += f"   攻击类型: {', '.join(atypes)}\n"
            app_section += "\n"
        elements.append({"tag": "markdown", "content": app_section})

    # 5. 攻击者画像
    if d["ip_data"]:
        attacker_section = "**攻击者画像**\n\n"
        for ip, data in sorted(d["ip_data"].items(), key=lambda x: -x[1]["count"]):
            geo = d["geo_map"].get(ip, "未知")
            risk = "🔴" if data["max_risk"] == 2 else "🟠" if data["max_risk"] == 1 else "⚪"
            apps_list = ", ".join(list(data["apps"])[:3])
            attacker_section += f"{risk} **{ip}** ({geo})\n"
            attacker_section += f"   异常: {data['count']}个 | 应用: {apps_list}\n\n"
        elements.append({"tag": "markdown", "content": attacker_section})

    # 6. WAF 失效根因
    root_cause = "**⚠️ WAF 失效根因**\n\n"
    if waf_stats:
        rate = waf_stats["success_rate"]
        if rate > 80:
            rate_warn = "🟡 需关注"
        elif rate > 50:
            rate_warn = "🟠 中危"
        else:
            rate_warn = "🔴 高危"
        root_cause += f"**WAF 拦截成功率: {rate}% {rate_warn}**\n"
        root_cause += f"   Safeline deny 拦截: {waf_stats['deny_count']} 次\n"
        root_cause += f"   Nginx 攻击成功(2xx): {waf_stats['success_2xx']} 次\n"
        root_cause += f"   攻击总量: {waf_stats['total']} 次\n\n"

    if passthrough:
        root_cause += f"**1. 拦截失效**: Safeline 显示 deny 但 Nginx 返回 2xx\n"
        root_cause += f"   涉及 {len(passthrough)} 个攻击 IP\n\n"

    if bypass_data or pure_bypass:
        root_cause += f"**2. 域名未注册**: 部分域名未在WAF注册\n"
        root_cause += f"   绕过 IP: {len(bypass_data)}, 纯绕过: {len(pure_bypass)}\n\n"

    elements.append({"tag": "markdown", "content": root_cause})

    # 7. AI 应急建议
    ai_urgent = []
    ai_important = []

    has_safeline_issue = len(passthrough) > 0 or len(bypass_data) > 0 or len(pure_bypass) > 0
    if has_safeline_issue:
        ai_urgent.append("完善 Safeline的拦截规则")
        high_risk_ips = [ip for ip, data in d["ip_data"].items() if data["max_risk"] >= 1]
        if high_risk_ips:
            ai_urgent.append(f"封禁高危攻击 IP ({', '.join(high_risk_ips[:5])})")

    for ip, data in d["ip_data"].items():
        ai_info = data.get("ai_info", {})
        if ai_info.get("assessment"):
            suggs = ai_info.get("suggestions", [])
            apps_list = ", ".join(list(data["apps"]))
            for s in suggs[:2]:
                if "紧急" in s or "立即" in s:
                    ai_urgent.append(f"{apps_list}: {s}")
                else:
                    ai_important.append(f"{apps_list}: {s}")

    suggest = "**📋 AI 应急响应建议**\n\n"
    suggest += "**🔴 紧急 (24小时内)**:\n"
    for i, s in enumerate(ai_urgent, 1):
        suggest += f"{i}. {s}\n"
    if not ai_urgent:
        suggest += "(无针对性紧急建议)\n"
    suggest += "\n"
    suggest += "**🟠 重要 (48小时内)**:\n"
    for i, s in enumerate(ai_important, 1):
        suggest += f"{i}. {s}\n"

    elements.append({"tag": "markdown", "content": suggest})

    # WAF 联动封禁状态
    if waf_result is not None:
        waf_status = ""
        if waf_result.get("error") == "未启用":
            waf_status = "**🔗 WAF 联动封禁**: 未启用\n"
        elif waf_result.get("blocked", 0) > 0:
            blocked_ips = waf_result.get("ips", [])[:10]
            waf_status = (
                f"**🔗 WAF 联动封禁**: ✅ 已封禁 **{waf_result['blocked']}** 个 IP\n"
                f"   封禁IP: {', '.join(blocked_ips)}"
                + (f" (共{len(waf_result.get('ips', []))}个)" if len(waf_result.get("ips", [])) > 10 else "")
                + "\n"
            )
        elif waf_result.get("failed", 0) > 0:
            waf_status = (
                f"**🔗 WAF 联动封禁**: ❌ 封禁失败 ({waf_result.get('error', '未知错误')})\n"
            )
        else:
            waf_status = "**🔗 WAF 联动封禁**: 无需要封禁的 IP\n"
        elements.append({"tag": "markdown", "content": waf_status})

    return {
        "msg_type": "interactive",
        "card": {
            "header": {
                "title": {
                    "tag": "plain_text",
                    "content": f"🤖 AI 雷池WAF安全分析 - {len(unique)}个异常 | 🔴{d['total_critical']} 🟠{d['total_high']}"
                },
                "template": d["title_template"]
            },
            "elements": elements
        }
    }
