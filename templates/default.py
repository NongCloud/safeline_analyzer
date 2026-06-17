"""规则引擎默认报告模板 - 飞书卡片格式

模板内容：
1. 概要统计
2. 应用风险排名
3. 攻击者画像
4. Top 15 重点事件
5. WAF 失效根因
6. 应急响应建议
"""
from .common import _common_data


def build_default_card(unique, passthrough, bypass_data, pure_bypass,
                       analyzed, start_time, end_time, cfg, waf_stats,
                       total_filtered=0, waf_result=None):
    """规则引擎分析报告模板 — 飞书卡片格式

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
    # 获取公共数据
    d = _common_data(unique, passthrough, bypass_data, pure_bypass,
                     analyzed, start_time, end_time, cfg, waf_stats)

    # 按应用统计漏洞类型
    app_vulns = {}
    for a in unique:
        app = a["app"]
        vuln = a.get("vuln", "未知")
        if app not in app_vulns:
            app_vulns[app] = set()
        app_vulns[app].add(vuln)

    elements = []

    org = (cfg or {}).get("REPORT_ORG", "某某集团")
    title = (cfg or {}).get("REPORT_TITLE", "WAF安全分析报告")
    summary = (
        f"**{org} {title}**\n"
        f"分析时间: {d['time_str']}\n"
        f"生成时间: {d['now']}\n\n"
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

    # 2. 应用风险排名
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

    # 3. 攻击者画像
    if d["ip_data"]:
        attacker_section = "**攻击者画像**\n\n"
        for ip, data in sorted(d["ip_data"].items(), key=lambda x: -x[1]["count"]):
            geo = d["geo_map"].get(ip, "未知")
            risk = "🔴" if data["max_risk"] == 2 else "🟠" if data["max_risk"] == 1 else "⚪"
            apps_list = ", ".join(list(data["apps"])[:3])
            attacker_section += f"{risk} **{ip}** ({geo})\n"
            attacker_section += f"   异常: {data['count']}个 | 应用: {apps_list}\n\n"
        elements.append({"tag": "markdown", "content": attacker_section})

    # 4. Top 15 重点事件
    sorted_unique = sorted(
        unique,
        key=lambda x: (0 if x.get("risk") == "critical" else 1, -x.get("score", 0))
    )[:15]
    if sorted_unique:
        detail_section = "**重点关注事件 (Top 15)**\n\n"
        for i, a in enumerate(sorted_unique, 1):
            risk_emoji = "🔴" if a.get("risk") == "critical" else "🟠"
            vuln = a.get("vuln", "未知漏洞")
            url = a.get("url", "N/A")
            if isinstance(url, str) and len(url) > 50:
                url = url[:50] + "..."
            detail_section += f"{risk_emoji} {i}. [{a['app']}] {url}\n"
            detail_section += f"   IP: {a['ip']} | 漏洞: {vuln}\n\n"
        elements.append({"tag": "markdown", "content": detail_section})

    # 5. WAF 失效根因
    if passthrough or bypass_data or pure_bypass:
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
            root_cause += f"**1. 旁路模式/拦截失效**: Safeline 显示 deny 但 Nginx 返回 2xx → 攻击穿透\n"
            root_cause += f"   涉及 {len(passthrough)} 个攻击 IP\n\n"

        if bypass_data or pure_bypass:
            root_cause += f"**2. 域名未注册**: 部分域名未在WAF注册，攻击直接到达 Nginx\n"
            root_cause += f"   绕过 IP: {len(bypass_data)}, 纯绕过: {len(pure_bypass)}\n\n"

        if d["all_vuln_types"]:
            type_list = ", ".join(sorted(d["all_vuln_types"])[:10])
            root_cause += f"**3. 规则覆盖不足**: 检测到 {type_list} 等攻击未能拦截\n\n"

        elements.append({"tag": "markdown", "content": root_cause})

    # 6. 应急建议
    suggest = "**📋 应急响应建议**\n\n"
    urgent_sugg = []
    important_sugg = []

    has_safeline_issue = len(passthrough) > 0 or len(bypass_data) > 0 or len(pure_bypass) > 0
    if has_safeline_issue:
        urgent_sugg.append("将 Safeline 切换为串联拦截模式")
        high_risk_ips = [ip for ip, d_item in d["ip_data"].items() if d_item["max_risk"] >= 1]
        if high_risk_ips:
            urgent_sugg.append(f"封禁高危攻击 IP ({', '.join(high_risk_ips[:5])})")

    for app_name in d["sorted_apps"][:3]:
        app = app_name[0]
        vulns = app_vulns.get(app, set())
        for vuln in vulns:
            vuln_lower = vuln.lower()
            if "nacos" in vuln_lower or "配置" in vuln:
                urgent_sugg.append(f"紧急检查 {app} 的 Nacos/配置接口，排查数据泄露")
            elif "任意表" in vuln or "任意用户" in vuln or "jeecg" in vuln_lower:
                urgent_sugg.append(f"审计 {app} 的 {vuln} 漏洞，检查数据是否被查询")
            elif "SQL" in vuln or "注入" in vuln:
                urgent_sugg.append(f"修复 {app} 的 SQL注入漏洞，升级框架版本")
            elif "backdoor" in vuln_lower or "后门" in vuln:
                urgent_sugg.append(f"重置 {app} 所有用户密码，排查后门账号")
            elif "目录" in vuln or "遍历" in vuln or "目录遍历" in vuln or "directory" in vuln_lower:
                urgent_sugg.append(f"修复 {app} 的目录遍历漏洞，检查敏感文件")
            elif "敏感文件" in vuln or "sensitive" in vuln_lower:
                urgent_sugg.append(f"检查 {app} 是否泄露敏感文件")

    important_sugg.append("修复WAF域名映射配置，覆盖所有业务域名")
    if bypass_data or pure_bypass:
        important_sugg.append("将未注册的域名加入WAF保护")
    if d["all_vuln_types"]:
        important_sugg.append(
            f"针对 [{', '.join(sorted(d['all_vuln_types'])[:5])}] 类型启用专用防护规则"
        )

    suggest += "**🔴 紧急 (24小时内)**:\n"
    for i, s in enumerate(urgent_sugg, 1):
        suggest += f"{i}. {s}\n"
    if not urgent_sugg:
        suggest += "(无针对性紧急建议)\n"
    suggest += "\n"
    suggest += "**🟠 重要 (48小时内)**:\n"
    for i, s in enumerate(important_sugg, 1):
        suggest += f"{i}. {s}\n"

    elements.append({"tag": "markdown", "content": suggest})

    # 7. WAF 联动封禁状态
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
                    "content": f"🚨 WAF安全告警 - {len(unique)}个异常 | 🔴{d['total_critical']} 🟠{d['total_high']}"
                },
                "template": d["title_template"]
            },
            "elements": elements
        }
    }
