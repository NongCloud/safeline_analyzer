"""企业微信通知模板 - WeChat Work 格式

使用企业微信群机器人 Webhook 发送 Markdown 消息。

配置（cfg 字典）：
- WECHAT_SEND: bool, 是否启用企业微信通知
- WECHAT_WEBHOOK: str, 企业微信 Webhook URL

消息格式：
- msg_type: "markdown"
- content: Markdown 文本（企业微信支持加粗、链接、列表）

企业微信 Markdown 限制：
- 不支持 emoji（使用文字替代）
- 文本不能超过 4096 字符
- 支持 [文字](url) 格式链接
- 支持 **加粗**
"""
import logging
import requests

from .common import _common_data

logger = logging.getLogger(__name__)


def build_wechat_message(unique, passthrough, bypass_data, pure_bypass,
                         analyzed, start_time, end_time, cfg, waf_stats,
                         total_filtered=0, waf_result=None):
    """企业微信 Markdown 消息模板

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
        企业微信消息 JSON 字典 (msg_type="markdown", content="...")
    """
    d = _common_data(unique, passthrough, bypass_data, pure_bypass,
                     analyzed, start_time, end_time, cfg, waf_stats)

    parts = []

    org = (cfg or {}).get("REPORT_ORG", "某某集团")
    title = (cfg or {}).get("REPORT_TITLE", "WAF安全分析报告")

    # 标题
    risk_color = "red" if d["total_critical"] > 0 else "orange" if d["total_high"] > 0 else "blue"
    parts.append(f"> <font color=\"{risk_color}\">**{org} {title}**</font>")

    # 概要
    parts.append("> 分析时间: %s" % d["time_str"])
    parts.append("> 生成时间: %s" % d["now"])
    parts.append("")
    parts.append(f"- 异常事件: **{len(unique)}** 个 (原始{len(unique)+total_filtered}个，已过滤{total_filtered}条)")
    parts.append(f"- 严重: **{d['total_critical']}**   高危: **{d['total_high']}**")
    parts.append(f"- deny穿透IP={len(passthrough)} | 绕过IP={len(bypass_data)} | 纯绕过={len(pure_bypass)}")
    parts.append(f"- 受影响应用: {len(d['apps'])} 个")

    if waf_stats:
        parts.append("")
        parts.append(f"- WAF拦截成功率: **{waf_stats['success_rate']}%**")
        parts.append(f"  (Safeline deny={waf_stats['deny_count']}, Nginx 2xx={waf_stats['success_2xx']}, 攻击总量={waf_stats['total']})")

    # 应用风险排名
    if d["sorted_apps"]:
        parts.append("")
        parts.append("------")
        parts.append("**应用风险排名**")
        for app_name, info in d["sorted_apps"][:5]:
            risk = "[严重]" if info["critical"] > 0 else "[高危]" if info["high"] > 0 else "[中低]"
            ips_str = ", ".join(list(info["ips"])[:3])
            parts.append(f"- **{app_name}** {risk} ({info['count']}个异常)")
            parts.append(f"  攻击IP: {ips_str}")
            atypes = list(info["types"])[:5]
            if atypes:
                parts.append(f"  攻击类型: {', '.join(atypes)}")

    # 攻击者画像
    if d["ip_data"]:
        parts.append("")
        parts.append("------")
        parts.append("**攻击者画像**")
        for ip, data in sorted(d["ip_data"].items(), key=lambda x: -x[1]["count"])[:10]:
            geo = d["geo_map"].get(ip, "未知")
            risk = "[严重]" if data["max_risk"] == 2 else "[高危]" if data["max_risk"] == 1 else ""
            apps_list = ", ".join(list(data["apps"])[:3])
            parts.append(f"- **{ip}** ({geo}) {risk} 异常:{data['count']}个 应用:{apps_list}")

    # Top 10 重点事件
    sorted_unique = sorted(
        unique,
        key=lambda x: (0 if x.get("risk") == "critical" else 1, -x.get("score", 0))
    )[:10]
    if sorted_unique:
        parts.append("")
        parts.append("------")
        parts.append("**重点事件 (Top 10)**")
        for i, a in enumerate(sorted_unique, 1):
            risk = "[严重]" if a.get("risk") == "critical" else "[高危]"
            vuln = a.get("vuln", "未知漏洞")
            url = a.get("url", "N/A")
            if isinstance(url, str) and len(url) > 40:
                url = url[:40] + "..."
            parts.append(f"- {i}. [{a['app']}] {risk} {url}")
            parts.append(f"  IP: {a['ip']} | 漏洞: {vuln}")

    # WAF 失效根因
    if passthrough or bypass_data or pure_bypass:
        parts.append("")
        parts.append("------")
        parts.append("**WAF 失效根因**")

        if waf_stats:
            rate = waf_stats["success_rate"]
            if rate > 80:
                rate_warn = "[需关注]"
            elif rate > 50:
                rate_warn = "[中危]"
            else:
                rate_warn = "[高危]"
            parts.append(f"- WAF拦截成功率: **{rate}%** {rate_warn}")
            parts.append(f"  Safeline deny拦截: {waf_stats['deny_count']} 次")
            parts.append(f"  Nginx攻击成功(2xx): {waf_stats['success_2xx']} 次")

        if passthrough:
            parts.append(f"- 旁路模式/拦截失效: Safeline deny但Nginx返回2xx，涉及 {len(passthrough)} 个IP")

        if bypass_data or pure_bypass:
            parts.append(f"- 域名未注册: 绕过IP={len(bypass_data)}, 纯绕过={len(pure_bypass)}")

        if d["all_vuln_types"]:
            type_list = ", ".join(sorted(d["all_vuln_types"])[:8])
            parts.append(f"- 规则覆盖不足: {type_list}")

    # 应急建议
    urgent_sugg = []
    important_sugg = []

    has_safeline_issue = len(passthrough) > 0 or len(bypass_data) > 0 or len(pure_bypass) > 0
    if has_safeline_issue:
        urgent_sugg.append("将 Safeline 切换为串联拦截模式")
        high_risk_ips = [ip for ip, d_item in d["ip_data"].items() if d_item["max_risk"] >= 1]
        if high_risk_ips:
            urgent_sugg.append(f"封禁高危攻击 IP ({', '.join(high_risk_ips[:5])})")

    important_sugg.append("修复WAF域名映射配置，覆盖所有业务域名")
    if bypass_data or pure_bypass:
        important_sugg.append("将未注册的域名加入WAF保护")

    parts.append("")
    parts.append("------")
    parts.append("**应急响应建议**")
    parts.append("**紧急 (24小时内)**:")
    for i, s in enumerate(urgent_sugg, 1):
        parts.append(f"- {s}")
    if not urgent_sugg:
        parts.append("- (无针对性紧急建议)")

    parts.append("**重要 (48小时内)**:")
    for i, s in enumerate(important_sugg, 1):
        parts.append(f"- {s}")

    # WAF 联动封禁状态
    if waf_result is not None:
        parts.append("")
        parts.append("------")
        parts.append("**WAF 联动封禁**")
        if waf_result.get("error") == "未启用":
            parts.append("- 未启用")
        elif waf_result.get("blocked", 0) > 0:
            blocked_ips = waf_result.get("ips", [])[:10]
            parts.append(f"- 已封禁 **{waf_result['blocked']}** 个 IP")
            parts.append(f"  封禁IP: {', '.join(blocked_ips)}")
        elif waf_result.get("failed", 0) > 0:
            parts.append(f"- 封禁失败: {waf_result.get('error', '未知错误')}")
        else:
            parts.append("- 无需要封禁的 IP")

    content = "\n".join(parts)

    return {
        "msg_type": "markdown",
        "content": content
    }


def send_wechat(msg_data, cfg=None):
    """通过企业微信 Webhook 发送 Markdown 消息

    Args:
        msg_data: 消息字典 (msg_type="markdown", content="...")
        cfg: 配置字典，需要 WECHAT_WEBHOOK
    """
    cfg = cfg or {}
    webhook = cfg.get("WECHAT_WEBHOOK", "")
    if not webhook:
        logger.info("[企业微信] 跳过: 未配置 WECHAT_WEBHOOK")
        return False

    try:
        resp = requests.post(webhook, json=msg_data, timeout=10)
        result = resp.json()
        if result.get("errcode") == 0:
            logger.info("[企业微信] 消息发送成功")
            return True
        else:
            logger.warning(f"[企业微信] 发送失败: {result}")
            return False
    except Exception as e:
        logger.warning(f"[企业微信] 发送异常: {e}")
        return False
