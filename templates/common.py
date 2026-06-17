"""公共数据提取 - 各模板共用的数据计算逻辑

提供：
- _to_beijing(): 时区转换
- _common_data(): 提取各模板共享的统计/汇总数据
"""
from datetime import datetime, timezone, timedelta

_beijing_tz = timezone(timedelta(hours=8))


def _to_beijing(dt):
    """将 datetime 转换为北京时间显示"""
    if dt.tzinfo is not None:
        return dt.astimezone(_beijing_tz)
    else:
        return dt.replace(tzinfo=timezone.utc).astimezone(_beijing_tz)


def _common_data(unique, passthrough, bypass_data, pure_bypass,
                 analyzed, start_time, end_time, cfg, waf_stats):
    """提取各模板共用的数据

    Returns:
        字典，包含:
        - total_critical, total_high
        - apps (按应用汇总)
        - sorted_apps (按风险排序)
        - ip_data (攻击者画像)
        - all_vuln_types
        - geo_map
        - time_str, now, title_template
    """
    total_critical = sum(1 for a in unique if a.get("risk") == "critical")
    total_high = sum(1 for a in unique if a.get("risk") == "high")

    # 按应用汇总
    apps = {}
    for a in unique:
        app = a["app"]
        if app not in apps:
            apps[app] = {"count": 0, "critical": 0, "high": 0,
                         "ips": set(), "urls": set(), "types": set()}
        apps[app]["count"] += 1
        if a.get("risk") == "critical":
            apps[app]["critical"] += 1
        elif a.get("risk") == "high":
            apps[app]["high"] += 1
        apps[app]["ips"].add(a["ip"])
        if a.get("url"):
            apps[app]["urls"].add(a["url"])
        if a.get("atypes"):
            apps[app]["types"].update(a["atypes"])

    sorted_apps = sorted(
        apps.items(),
        key=lambda x: -x[1]["critical"] * 100 - x[1]["high"] * 10 - x[1]["count"]
    )

    # 从 unique 条目中收集 IP 地理信息（来自 Nginx geoip 字段）
    geo_map = {}
    for a in unique:
        ip = a.get("ip")
        geo_display = a.get("geo_display", "")
        if ip and geo_display:
            geo_map[ip] = geo_display

    all_vuln_types = set()
    for a in unique:
        if a.get("vuln"):
            all_vuln_types.add(a["vuln"])

    # 收集所有攻击IP及地理信息
    ip_data = {}
    for a in unique:
        ip = a["ip"]
        if ip not in ip_data:
            ip_data[ip] = {"count": 0, "apps": set(), "max_risk": 0}
        ip_data[ip]["count"] += 1
        ip_data[ip]["apps"].add(a["app"])
        if a.get("risk") == "critical":
            ip_data[ip]["max_risk"] = 2
        elif a.get("risk") == "high" and ip_data[ip]["max_risk"] < 1:
            ip_data[ip]["max_risk"] = 1

    time_str = _to_beijing(start_time).strftime("%Y-%m-%d %H:%M") + " ~ " + _to_beijing(end_time).strftime("%Y-%m-%d %H:%M")
    now = _to_beijing(datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M")
    title_template = "red" if total_critical > 0 else "orange" if total_high > 0 else "blue"

    return {
        "total_critical": total_critical,
        "total_high": total_high,
        "apps": apps,
        "sorted_apps": sorted_apps,
        "ip_data": ip_data,
        "all_vuln_types": all_vuln_types,
        "geo_map": geo_map,
        "time_str": time_str,
        "now": now,
        "title_template": title_template,
    }
