import pytest

AppTest = pytest.importorskip("streamlit.testing.v1").AppTest


def test_streamlit_app_runs_a_bout(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    app = AppTest.from_file("../streamlit_app.py", default_timeout=120)
    app.run()
    assert not app.exception
    assert app.radio[0].options == ["Offline (deterministic agents)"]

    app.selectbox[0].select("02-admin-export").run()
    next(button for button in app.button if button.label == "Run bout").click().run()
    assert not app.exception
    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["Exploits proven"] == "1"
    assert metrics["Regression tests"] == "1"
    assert any(s.value.startswith("Ed25519 signature valid. Verdict FIXED") for s in app.success)

    next(button for button in app.button if button.label == "Try to rewrite the latest event").click().run()
    assert any("SQLite refused the edit: events are append-only." in m.value for m in app.markdown)
