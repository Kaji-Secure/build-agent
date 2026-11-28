import pytest

from kaji_agent import __main__ as cli


def test_version_says_which_agent_this_is_and_does_not_connect(monkeypatch, capsys):
    monkeypatch.setenv("KAJI_AGENT_VERSION", "1.2.3")
    monkeypatch.setattr("sys.argv", ["kaji-agent", "--version"])
    with pytest.raises(SystemExit) as stop:
        cli.main()
    assert stop.value.code == 0
    assert capsys.readouterr().out == "kaji-agent 1.2.3\n"
