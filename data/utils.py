"""工具函数"""
from datetime import datetime, timedelta
from typing import Any, Dict


def safe_get(log: Dict, *keys: str) -> Any:
    for key in keys:
        if key in log: return log[key]
    parsed = log.get("parsed", {})
    if isinstance(parsed, dict):
        for key in keys:
            if key in parsed: return parsed[key]
    return None


def parse_datetime(dt_str: str) -> datetime:
    if not dt_str: return None
    return datetime.strptime(dt_str, "%Y-%m-%d %H:%M:%S")


def get_time_range(start_str: str, end_str: str):
    """获取分析时间范围。用户输入的是北京时间，自动转换为 UTC。"""
    import datetime as _dt
    beijing_tz = _dt.timezone(_dt.timedelta(hours=8))
    
    def _parse_and_convert(dt_str: str) -> datetime:
        dt = parse_datetime(dt_str) if dt_str else None
        if dt:
            # 如果没有时区信息，视为北京时间，转为 UTC
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=beijing_tz).astimezone(_dt.timezone.utc)
        return dt
    
    start_dt = _parse_and_convert(start_str)
    end_dt = _parse_and_convert(end_str)
    if not start_dt or not end_dt:
        # 默认：最近120分钟，自动转为 UTC
        end_dt = datetime.now(beijing_tz).astimezone(_dt.timezone.utc)
        start_dt = end_dt - timedelta(minutes=120)
    elif end_dt < start_dt:
        raise ValueError("结束时间不能早于开始时间")
    return start_dt, end_dt


def clean_host(host: str) -> str:
    if not host or isinstance(host, (dict, list)): return "未知应用"
    host = str(host)
    if host.startswith("http://") or host.startswith("https://"):
        return host.split("//")[-1]
    return host.split(":")[0]


def analyze_request_burst(nginx_logs: list, window_seconds: int = 60) -> dict:
    if len(nginx_logs) < 5:
        return {"burst_detected": False, "max_rps": 0, "burst_windows": 0}
    timestamps = []
    for log in nginx_logs:
        ts_str = safe_get(log, "@timestamp", "")
        if not ts_str: continue
        try:
            ts = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00")).replace(tzinfo=None)
            timestamps.append(ts)
        except (ValueError, TypeError): continue
    if len(timestamps) < 5:
        return {"burst_detected": False, "max_rps": 0, "burst_windows": 0}
    timestamps.sort()
    total_duration = max((timestamps[-1] - timestamps[0]).total_seconds(), 1)
    max_rps, burst_windows = 0, 0
    for i in range(len(timestamps)):
        window_end = timestamps[i] + timedelta(seconds=window_seconds)
        count = sum(1 for ts in timestamps[i:] if ts <= window_end)
        rps = count / window_seconds
        if rps > max_rps: max_rps = rps
        if rps > 2.0: burst_windows += 1
    avg_rps = len(timestamps) / total_duration
    return {"burst_detected": max_rps > avg_rps * 3 and max_rps > 2.0,
            "max_rps": round(max_rps, 2), "avg_rps": round(avg_rps, 2),
            "burst_windows": burst_windows, "total_duration_seconds": round(total_duration, 1)}


def analyze_response_sizes(nginx_logs: list) -> dict:
    sizes = []
    for log in nginx_logs:
        bb = safe_get(log, "body_bytes_sent")
        if bb is not None:
            try: sizes.append(int(bb))
            except: pass
    if not sizes:
        return {"max_size_kb": 0, "avg_size_kb": 0, "large_responses": 0,
                "data_leak_suspicious": False, "total_bytes": 0}
    max_size, avg_size, total_bytes = max(sizes), sum(sizes)/len(sizes), sum(sizes)
    large = sum(1 for s in sizes if s > 50*1024)
    return {"max_size_kb": round(max_size/1024, 1), "avg_size_kb": round(avg_size/1024, 1),
            "large_responses": large, "total_bytes": total_bytes, "total_kb": round(total_bytes/1024,1),
            "data_leak_suspicious": large > 0 and len(sizes) > 5}
