"""AI 客户端模块 - 标准化多厂商 LLM 接口

支持的 AI 提供商：
- openai: OpenAI 兼容 API (vLLM, Ollama, 本地部署等)
- deepseek: DeepSeek 官方 API
- qwen: 阿里云通义千问 API
- dashscope: 阿里云 DashScope API
- siliconflow: 硅基流动 API
- custom: 自定义 OpenAI 兼容 API（默认模式）

所有提供商统一使用 OpenAI 兼容的 chat completions 接口格式。
"""
import json
import logging
import os
import time
from typing import Dict, List, Optional

import requests

logger = logging.getLogger(__name__)


class AIProvider:
    """AI 提供商基类"""

    def __init__(self, cfg: dict):
        self.model = cfg.get("AI_MODEL", "qwen3.6-35b")
        self.api_key = cfg.get("AI_API_KEY", "")
        self.max_tokens = cfg.get("AI_MAX_TOKENS", 8192)
        self.timeout = cfg.get("AI_TIMEOUT", 180)
        self.temperature = cfg.get("AI_TEMPERATURE", 0.1)
        self.base_url = self._get_base_url(cfg)

    def _get_base_url(self, cfg: dict) -> str:
        """获取 API 基础 URL，各提供商可覆盖"""
        return cfg.get("AI_BASE_URL", "")

    def chat(self, messages: List[Dict], stream: bool = True) -> str:
        """
        调用 chat completions API

        Args:
            messages: [{"role": "system", "content": "..."}, {"role": "user", "content": "..."}]
            stream: 是否使用流式响应

        Returns:
            LLM 返回的完整文本内容
        """
        raise NotImplementedError

    def chat_completions_url(self) -> str:
        """获取 chat completions 端点 URL"""
        return f"{self.base_url.rstrip('/')}/v1/chat/completions"

    def _build_headers(self) -> Dict[str, str]:
        """构建请求头"""
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    def _build_payload(self, messages: List[Dict], stream: bool = True) -> Dict:
        """构建请求体"""
        return {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "stream": stream,
        }

    def _stream_response(self, url: str, headers: Dict, payload: Dict) -> str:
        """处理流式响应"""
        full_response = ""
        for attempt in range(3):
            try:
                resp = requests.post(url, json=payload, headers=headers,
                                     stream=True, timeout=self.timeout)
                resp.raise_for_status()
                for line in resp.iter_lines():
                    if not line:
                        continue
                    text = line.decode("utf-8")
                    if text.startswith("data: "):
                        data_str = text[6:].strip()
                        if data_str == "[DONE]":
                            break
                        try:
                            chunk = json.loads(data_str)
                            delta = chunk.get("choices", [{}])[0].get("delta", {})
                            content = delta.get("content", "")
                            if content:
                                full_response += content
                        except json.JSONDecodeError:
                            pass
                if full_response:
                    return full_response
            except requests.exceptions.Timeout:
                logger.warning(f"[AI] 超时，重试 {attempt + 1}/3")
                time.sleep(2)
            except requests.exceptions.ConnectionError:
                raise
            except Exception as e:
                logger.error(f"[AI] 请求失败: {e}")
                raise
        return full_response


class OpenAIProvider(AIProvider):
    """OpenAI 兼容 API (vLLM, Ollama, 本地部署, 自定义)"""

    def _get_base_url(self, cfg: dict) -> str:
        return cfg.get("AI_BASE_URL", "")

    def chat(self, messages: List[Dict], stream: bool = True) -> str:
        url = self.chat_completions_url()
        headers = self._build_headers()
        payload = self._build_payload(messages, stream)
        return self._stream_response(url, headers, payload)


class DeepSeekProvider(AIProvider):
    """DeepSeek 官方 API"""

    def _get_base_url(self, cfg: dict) -> str:
        return cfg.get("AI_BASE_URL", "https://api.deepseek.com")

    def chat(self, messages: List[Dict], stream: bool = True) -> str:
        url = self.chat_completions_url()
        headers = self._build_headers()
        payload = self._build_payload(messages, stream)
        return self._stream_response(url, headers, payload)


class QwenProvider(AIProvider):
    """阿里云通义千问 API (DashScope)"""

    def _get_base_url(self, cfg: dict) -> str:
        return cfg.get("AI_BASE_URL", "https://dashscope.aliyuncs.com/compatible-mode")

    def chat(self, messages: List[Dict], stream: bool = True) -> str:
        url = self.chat_completions_url()
        headers = self._build_headers()
        payload = self._build_payload(messages, stream)
        return self._stream_response(url, headers, payload)


class SiliconFlowProvider(AIProvider):
    """硅基流动 API"""

    def _get_base_url(self, cfg: dict) -> str:
        return cfg.get("AI_BASE_URL", "https://api.siliconflow.cn")

    def chat(self, messages: List[Dict], stream: bool = True) -> str:
        url = self.chat_completions_url()
        headers = self._build_headers()
        payload = self._build_payload(messages, stream)
        return self._stream_response(url, headers, payload)


# 提供商注册表
PROVIDERS = {
    "openai": OpenAIProvider,
    "deepseek": DeepSeekProvider,
    "qwen": QwenProvider,
    "dashscope": QwenProvider,
    "siliconflow": SiliconFlowProvider,
    "custom": OpenAIProvider,
    "vllm": OpenAIProvider,
    "ollama": OpenAIProvider,
}


def get_provider(cfg: dict) -> AIProvider:
    """
    根据配置获取 AI 提供商实例

    Args:
        cfg: 配置字典，包含 AI_PROVIDER 和相应参数

    Returns:
        AIProvider 实例
    """
    provider_name = cfg.get("AI_PROVIDER", "openai").lower().strip()
    provider_class = PROVIDERS.get(provider_name, OpenAIProvider)
    provider = provider_class(cfg)
    logger.info(f"[AI] 使用提供商: {provider_name} (model={provider.model}, url={provider.base_url})")
    return provider


def chat_completion(messages: List[Dict], cfg: dict, stream: bool = True) -> str:
    """
    统一的 chat completion 入口

    Args:
        messages: 消息列表
        cfg: 配置字典
        stream: 是否流式

    Returns:
        LLM 返回的文本
    """
    provider = get_provider(cfg)
    return provider.chat(messages, stream=stream)
