"""Discord and Microsoft Teams alert channels: URL allow-lists and message formats."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.monitoring import alerts  # noqa: E402

P = {"event": "monitor.findings_changed", "monitor": {"id": "m", "name": "Shop", "target": "https://shop.test"},
     "run": {"id": "r", "status": "completed", "summary": {"grade": "D", "risk_score": 71}},
     "findings": {"new": [{"severity": "critical", "title": "SQL injection @everyone", "url": "https://shop.test/x"}]},
     "dashboard_url": "https://app.test/#/monitoring/m"}


@pytest.mark.parametrize("kind,url,ok", [
    ("discord", "https://discord.com/api/webhooks/1/abc", True),
    ("discord", "https://discord.com.evil.test/api/webhooks/1/abc", False),
    ("discord", "https://discord.com/channels/1", False),
    ("teams", "https://contoso.webhook.office.com/webhookb2/x", True),
    ("teams", "https://prod-01.westus.logic.azure.com/workflows/x", True),
    ("teams", "https://webhook.office.com.evil.test/x", False),
    ("slack", "https://hooks.slack.com/services/x", True),
])
def test_url_allow_lists(kind, url, ok, monkeypatch):
    async def fine(u):
        return {}
    monkeypatch.setattr(alerts, "validate_url", fine)
    if ok:
        assert asyncio.run(alerts.validate_channel_url(kind, url)) == url
    else:
        with pytest.raises(alerts.ChannelError):
            asyncio.run(alerts.validate_channel_url(kind, url))


def test_message_formats():
    d = alerts.discord_message(P)
    assert d["allowed_mentions"] == {"parse": []} and "🔴" in d["content"] and "[Open in Cataphract](https://app.test/#/monitoring/m)" in d["content"]
    assert len(d["content"]) <= 1900
    legacy = alerts.teams_message(P, "https://contoso.webhook.office.com/webhookb2/x")
    assert set(legacy) == {"text"} and "SQL injection" in legacy["text"]
    card = alerts.teams_message(P, "https://prod-01.westus.logic.azure.com/workflows/x")
    assert card["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
