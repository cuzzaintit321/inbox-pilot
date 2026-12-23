from types import SimpleNamespace
from unittest.mock import patch

from openai import OpenAIError

from app.drafts import draft_reply, safe_fallback


def test_safe_fallback_handles_missing_and_punctuation_names():
    assert safe_fallback({"from_name": "Taylor Recruiting"}).startswith("Hi Taylor,")
    assert safe_fallback({"from_name": ""}).startswith("Hi there,")
    assert safe_fallback({"from_name": "---"}).startswith("Hi there,")


def test_draft_reply_uses_fallback_without_api_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    thread = {"from_name": "Alex HR", "messages": [{"from_email": "a@b.com", "body": "Hi?"}]}
    body, is_ai = draft_reply(thread)
    assert is_ai is False
    assert "Hi Alex," in body


def test_draft_reply_calls_openai_with_timeout(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
    monkeypatch.setenv("OPENAI_TIMEOUT_SECONDS", "12")
    thread = {
        "from_name": "Alex",
        "messages": [{"from_email": "alex@example.com", "body": "When are you free?"}],
    }
    with patch("app.drafts.OpenAI") as mock_client:
        mock_client.return_value.responses.create.return_value = SimpleNamespace(
            output_text="Hi Alex,\n\nTuesday works well.\n\nBest"
        )
        body, is_ai = draft_reply(thread)

    assert is_ai is True
    assert "Tuesday works well." in body
    assert mock_client.call_args.kwargs["timeout"] == 12.0


def test_draft_reply_falls_back_on_openai_error(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
    thread = {
        "from_name": "Sam",
        "messages": [{"from_email": "sam@example.com", "body": "Can you confirm?"}],
    }
    with patch("app.drafts.OpenAI") as mock_client:
        mock_client.return_value.responses.create.side_effect = OpenAIError("boom")
        body, is_ai = draft_reply(thread)

    assert is_ai is False
    assert "Hi Sam," in body


def test_draft_reply_falls_back_on_empty_output(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-key")
    thread = {
        "from_name": "Sam",
        "messages": [{"from_email": "sam@example.com", "body": "Can you confirm?"}],
    }
    with patch("app.drafts.OpenAI") as mock_client:
        mock_client.return_value.responses.create.return_value = SimpleNamespace(
            output_text="   "
        )
        body, is_ai = draft_reply(thread)

    assert is_ai is False
    assert "Hi Sam," in body
