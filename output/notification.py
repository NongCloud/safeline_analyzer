"""消息发送模块 - 负责报告消息的组装与发送

职责：
1. 根据分析结果组装消息卡片（飞书 / 企业微信）
2. 支持多种报告模板（规则 / AI / 未来扩展）
3. 统一通过 webhook 发送

扩展方式：
- 新增模板：在 templates/ 下实现 build_xxx_card()，注册到 get_template_func()
- 新增渠道：实现 _send_via_xxx() 函数，在 send_report() 中调用
"""
import logging

from safeline_analyzer.templates import (
    build_default_card,
    build_ai_card,
    build_wechat_message,
    send_wechat,
)

logger = logging.getLogger(__name__)


def send_report(unique, passthrough, bypass_data, pure_bypass,
                analyzed, start_time, end_time, cfg=None,
                waf_stats=None, template="default", waf_result=None):
    """统一消息发送接口

    Args:
        template: 模板类型 - "default"(规则引擎), "ai"(AI分析)
        unique: 异常事件列表（已排序去重）
        passthrough/bypass_data/pure_bypass: 各种绕过数据
        analyzed: 规则引擎分析结果
        start_time/end_time: 分析时间范围
        cfg: 配置字典
        waf_stats: WAF拦截统计
        waf_result: WAF联动封禁结果
        """
    # 过滤低威胁和误报项
    from .output import _filter_out_report_items
    report_items, filtered_items = _filter_out_report_items(unique)

    # 无真实威胁则跳过发送
    if not report_items:
        logger.info(f"[通知] 跳过: 无真实威胁（全部 {len(unique)} 条已过滤）")
        return

    cfg = cfg or {}

    # 发送飞书消息
    _send_feishu(report_items, passthrough, bypass_data, pure_bypass,
                 analyzed, start_time, end_time, cfg, waf_stats,
                 template, len(filtered_items), waf_result)

    # 发送企业微信消息（如果启用）
    if cfg.get("WECHAT_SEND", False):
        _send_wechat(report_items, passthrough, bypass_data, pure_bypass,
                     analyzed, start_time, end_time, cfg, waf_stats,
                     len(filtered_items), waf_result)


def _send_feishu(unique, passthrough, bypass_data, pure_bypass,
                 analyzed, start_time, end_time, cfg, waf_stats,
                 template, total_filtered, waf_result=None):
    """通过飞书 Webhook 发送消息卡片"""
    template_func = get_template_func(template)
    if template_func is None:
        logger.warning(f"[消息] 未找到模板: {template}, 使用 default")
        template_func = build_default_card

    card_data = template_func(unique, passthrough, bypass_data, pure_bypass,
                              analyzed, start_time, end_time, cfg, waf_stats,
                              total_filtered=total_filtered, waf_result=waf_result)

    _send_via_webhook(card_data, cfg)


def _send_wechat(unique, passthrough, bypass_data, pure_bypass,
                 analyzed, start_time, end_time, cfg, waf_stats,
                 total_filtered, waf_result=None):
    """通过企业微信 Webhook 发送 Markdown 消息"""
    msg_data = build_wechat_message(unique, passthrough, bypass_data, pure_bypass,
                                    analyzed, start_time, end_time, cfg, waf_stats,
                                    total_filtered=total_filtered, waf_result=waf_result)
    send_wechat(msg_data, cfg)


def get_template_func(name: str):
    """根据模板名称获取构建函数

    模板注册表，新增模板只需在此添加映射
    """
    templates = {
        "default": build_default_card,
        "ai": build_ai_card,
    }
    return templates.get(name)


def _send_via_webhook(card_data: dict, cfg: dict = None):
    """统一通过飞书 webhook 发送"""
    webhook = (cfg or {}).get("FEISHU_WEBHOOK", "")
    if not webhook:
        logger.info("[消息] 跳过: 未配置 FEISHU_WEBHOOK")
        return

    import requests
    try:
        resp = requests.post(webhook, json=card_data, timeout=10)
        result = resp.json()
        if result.get("StatusCode") == 0 or result.get("code") == 0:
            logger.info("[消息] 报告发送成功")
        else:
            logger.warning(f"[消息] 发送失败: {result}")
    except Exception as e:
        logger.warning(f"[消息] 发送异常: {e}")
