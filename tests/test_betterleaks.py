import json
import subprocess
from unittest.mock import MagicMock

import pytest

from pumpkin.betterleaks import (
    BetterleaksError,
    get_secrets,
    parse_secrets,
)
from pumpkin.settings import settings

BINARY = "/usr/local/bin/betterleaks"


def finding(rule: str, value: str) -> dict:
    return {"RuleID": rule, "Secret": value, "Match": value}


def output(*findings: dict) -> bytes:
    return json.dumps(list(findings)).encode()


def completed(
    stdout: bytes = b"[]",
    returncode: int = 0,
    stderr: bytes = b"",
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        [], returncode, stdout=stdout, stderr=stderr
    )


@pytest.fixture
def which(monkeypatch):
    mock = MagicMock(return_value=BINARY)
    monkeypatch.setattr("shutil.which", mock)

    return mock


@pytest.fixture
def run(monkeypatch, which):
    mock = MagicMock(return_value=completed())
    monkeypatch.setattr("subprocess.run", mock)

    return mock


class TestParseSecrets:
    def test_reads_findings(self):
        stdout = output(finding("slack", "xoxb-1"), finding("aws", "a"))
        secrets = parse_secrets(stdout)

        assert [(i.rule, i.matches) for i in secrets] == [
            ("slack", ["xoxb-1"]),
            ("aws", ["a"]),
        ]

    def test_empty(self):
        assert parse_secrets(output()) == []

    def test_null_findings(self):
        assert parse_secrets(b"null") == []

    @pytest.mark.parametrize(
        "stdout",
        [
            b"",
            b"not json",
            b'{"a": 1}',
            b'[{"RuleID": "R"}]',
            b'[{"Secret": "x"}]',
        ],
    )
    def test_bad_output_raises(self, stdout):
        with pytest.raises(BetterleaksError):
            parse_secrets(stdout)


class TestGetSecrets:
    def test_returns_secrets(self, run):
        run.return_value = completed(output(finding("Rule", "x")))

        assert [i.matches for i in get_secrets("/scan")] == [["x"]]

    def test_sends_expected_command(self, run, which, monkeypatch):
        monkeypatch.setattr(
            settings, "betterleaks_binary", "betterleaks-custom"
        )
        monkeypatch.setattr(settings, "betterleaks_timeout", 42.0)

        get_secrets("/scan")

        which.assert_called_once_with("betterleaks-custom")
        run.assert_called_once_with(
            [
                BINARY,
                "dir",
                "/scan",
                "--no-banner",
                "--log-level",
                "error",
                "--report-format",
                "json",
                "--report-path",
                "-",
            ],
            capture_output=True,
            check=False,
            timeout=42.0,
        )

    def test_exit_one_with_report_is_findings(self, run):
        run.return_value = completed(output(finding("r", "x")), 1)

        assert [i.matches for i in get_secrets("/scan")] == [["x"]]

    def test_confidence_flag_added_when_set(self, run, monkeypatch):
        monkeypatch.setattr(settings, "betterleaks_confidence", "medium")

        get_secrets("/scan")

        assert run.call_args.args[0][-2:] == ["--confidence", "medium"]

    def test_confidence_flag_omitted_by_default(self, run, monkeypatch):
        monkeypatch.setattr(settings, "betterleaks_confidence", None)

        get_secrets("/scan")

        assert "--confidence" not in run.call_args.args[0]

    def test_missing_binary_raises_without_running(self, run, which):
        which.return_value = None

        with pytest.raises(BetterleaksError, match="not found"):
            get_secrets("/scan")

        run.assert_not_called()

    def test_nonzero_exit_raises_with_stderr(self, run):
        run.return_value = completed(b"", 1, b"Error: target does not exist")

        with pytest.raises(BetterleaksError, match="target does not exist"):
            get_secrets("/scan")

    def test_unexpected_exit_code_raises(self, run):
        run.return_value = completed(output(), 2, b"bad flag")

        with pytest.raises(BetterleaksError, match="bad flag"):
            get_secrets("/scan")

    def test_timeout_raises(self, run):
        run.side_effect = subprocess.TimeoutExpired("betterleaks", 1)

        with pytest.raises(BetterleaksError, match="timed out"):
            get_secrets("/scan")
