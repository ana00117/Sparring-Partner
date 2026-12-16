import json
import os

from sparring.domain.ports import LlmRefusal, LlmResult, LlmUnavailable

MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"


def credentials_present() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


class AnthropicProvider:
    """Claude adapter. Structured outputs keep replies machine-checkable, and server-side fallbacks keep a
    policy decline from stalling the bout. The deterministic path still covers any refusal that gets through."""

    name = "claude"

    def __init__(self, client=None, model: str = MODEL, effort: str = "high", max_tokens: int = 16000):
        if client is None:
            try:
                import anthropic
            except ImportError as exc:
                raise LlmUnavailable("install the claude extra: pip install 'sparring-partner[claude]'") from exc
            client = anthropic.AsyncAnthropic()
        self._client = client
        self.model = model
        self._effort = effort
        self._max_tokens = max_tokens

    async def complete_json(self, system: str, prompt: str, schema: dict) -> LlmResult:
        response = await self._client.beta.messages.create(
            model=self.model,
            max_tokens=self._max_tokens,
            system=system,
            messages=[{"role": "user", "content": prompt}],
            output_config={"effort": self._effort, "format": {"type": "json_schema", "schema": schema}},
            betas=[FALLBACK_BETA],
            fallbacks="default",
        )
        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            raise LlmRefusal(getattr(details, "category", None) or "declined")
        if response.stop_reason == "max_tokens":
            raise LlmUnavailable("reply hit max_tokens")
        text = next((block.text for block in response.content if block.type == "text"), None)
        if text is None:
            raise LlmUnavailable("reply had no text block")
        return LlmResult(
            data=json.loads(text),
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
            model=response.model,
        )
