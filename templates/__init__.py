"""报告模板模块 - 各类消息卡片的模板定义

职责：
1. 提供公共数据提取函数（common.py）
2. 提供飞书卡片模板（default.py / ai.py）
3. 提供企业微信消息模板（wechat.py）

扩展方式：
- 新增模板：在 templates/ 下新建 xxx.py，导出 build_xxx_card() 函数
- 注册模板：在 output/notification.py 的 get_template_func() 中注册映射
"""

from .common import _common_data, _to_beijing
from .default import build_default_card
from .ai import build_ai_card
from .wechat import build_wechat_message, send_wechat

__all__ = [
    "_common_data",
    "_to_beijing",
    "build_default_card",
    "build_ai_card",
    "build_wechat_message",
    "send_wechat",
]
