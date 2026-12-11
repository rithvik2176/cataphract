"""The configuration check reports AI as available by the same test the reasoning and remediation code uses."""
from app import checkconfig


def test_llm_is_reported_for_a_key_a_token_or_a_cli_profile(monkeypatch, tmp_path):
    for v in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert checkconfig.integrations()["llm"] is False
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "t")
    assert checkconfig.integrations()["llm"] is True
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN")
    (tmp_path / ".config" / "anthropic").mkdir(parents=True)
    assert checkconfig.integrations()["llm"] is True
