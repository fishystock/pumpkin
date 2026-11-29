import os
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests
from tqdm import tqdm

from pumpkin import cli
from pumpkin.betterleaks import BetterleaksError, Secret
from pumpkin.bundles import SeenBundles
from pumpkin.settings import settings


class TestParseArguments:
    @pytest.mark.parametrize(
        ("target", "domain"),
        [
            ("sub.example.com", "sub.example.com"),
            ("Example.COM", "example.com"),
            ("example.com:8080/path", "example.com"),
            ("https://example.com/a?b=c", "example.com"),
        ],
    )
    def test_accepts_domain_or_url(self, target, domain):
        assert cli.parse_arguments(["-u", target]).domain == domain

    @pytest.mark.parametrize("target", ["", "https://", "http://[bad"])
    def test_rejects_missing_hostname(self, target, capsys):
        with pytest.raises(SystemExit):
            cli.parse_arguments(["-u", target])

        assert "argument -u/--url:" in capsys.readouterr().err

    def test_requires_url(self, capsys):
        with pytest.raises(SystemExit):
            cli.parse_arguments([])

        assert "-u/--url" in capsys.readouterr().err

    def test_subdomains_enabled_by_default(self):
        assert cli.parse_arguments(["-u", "example.com"]).subdomains is True

    def test_no_subdomains_disables_lookup(self):
        arguments = cli.parse_arguments(
            ["-u", "example.com", "--no-subdomains"]
        )

        assert arguments.subdomains is False

    def test_headers_are_repeatable(self):
        arguments = cli.parse_arguments(
            [
                "-u",
                "example.com",
                "-H",
                "X-HackerOne-Username: blah blah",
                "--header",
                "X-Other:value:with:colons",
            ]
        )

        assert arguments.headers == [
            ("X-HackerOne-Username", "blah blah"),
            ("X-Other", "value:with:colons"),
        ]

    @pytest.mark.parametrize("header", ["no-separator", ": value"])
    def test_rejects_malformed_header(self, header, capsys):
        with pytest.raises(SystemExit):
            cli.parse_arguments(["-u", "example.com", "-H", header])

        assert "argument -H/--header:" in capsys.readouterr().err


@pytest.fixture
def betterleaks_found(monkeypatch):
    monkeypatch.setattr(
        cli, "get_installation_path", lambda: "/bin/betterleaks"
    )


@pytest.fixture
def scanned(monkeypatch):
    calls = []
    monkeypatch.setattr(
        cli, "scan_domain", lambda domain, **_: calls.append(domain) or set()
    )

    return calls


def scan(domain: str, discover: bool = True) -> set[str]:
    return cli.scan_domain(
        domain,
        "example.com",
        discover,
        tqdm(disable=True),
        2,
        SeenBundles(),
    )


def write_bundle(directory: str, name: str, content: bytes) -> None:
    with open(os.path.join(directory, name), "wb") as file:
        file.write(content)


class TestScanDomain:
    def test_fetches_bundles_then_scans_once(self, monkeypatch):
        fetched = []
        scanned_directories = []
        monkeypatch.setattr(
            cli,
            "get_bundles",
            lambda session, domain: iter(["a.js", "b.js", "c.js"]),
        )
        monkeypatch.setattr(
            cli,
            "fetch_bundle",
            lambda session, url, **_: fetched.append(url) or set(),
        )
        monkeypatch.setattr(
            cli,
            "get_secrets",
            lambda path: scanned_directories.append(sorted(fetched)) or [],
        )

        scan("example.com")

        assert scanned_directories == [["a.js", "b.js", "c.js"]]

    def test_follows_bundle_links(self, monkeypatch):
        links = {"a.js": {"b.js"}, "b.js": {"a.js", "c.js"}}
        fetched = []
        monkeypatch.setattr(
            cli, "get_bundles", lambda session, domain: iter(["a.js"])
        )
        monkeypatch.setattr(
            cli,
            "fetch_bundle",
            lambda session, url, **_: (
                fetched.append(url) or links.get(url, set())
            ),
        )
        monkeypatch.setattr(cli, "get_secrets", lambda path: [])

        scan("example.com")

        assert sorted(fetched) == ["a.js", "b.js", "c.js"]

    @pytest.mark.parametrize(
        ("discover", "expected"), [(True, {"api.example.com"}), (False, set())]
    )
    def test_returns_subdomains_from_bundles(
        self, monkeypatch, discover, expected
    ):
        def fetch(session, url, domain, directory, seen):
            write_bundle(
                directory, url, b'"https://api.example.com/" "cdn.other.com"'
            )

            return set()

        monkeypatch.setattr(
            cli, "get_bundles", lambda session, domain: iter(["a.js"])
        )
        monkeypatch.setattr(cli, "fetch_bundle", fetch)
        monkeypatch.setattr(cli, "get_secrets", lambda path: [])

        assert scan("www.example.com", discover) == expected

    def test_fetch_error_propagates(self, monkeypatch):
        def fail(session, url, **_):
            raise OSError("disk full")

        monkeypatch.setattr(
            cli, "get_bundles", lambda session, domain: iter(["a.js"])
        )
        monkeypatch.setattr(cli, "fetch_bundle", fail)

        with pytest.raises(OSError, match="disk full"):
            scan("example.com")


class TestCrawl:
    def test_follows_each_discovery_once(self):
        discoveries = {
            "a": {"b", "c"},
            "b": {"a", "c"},
            "c": {"d"},
        }
        calls = []

        def work(item):
            calls.append(item)

            return discoveries.get(item, set())

        with ThreadPoolExecutor(max_workers=2) as executor:
            cli.crawl(executor, iter(["a"]), work, 2)

        assert sorted(calls) == ["a", "b", "c", "d"]

    def test_pulls_items_only_as_workers_free_up(self):
        pulled = []

        def source():
            for item in ["a", "b", "c", "d"]:
                pulled.append(item)

                yield item

        started = []

        def work(item):
            started.append(len(pulled))

            return set()

        with ThreadPoolExecutor(max_workers=1) as executor:
            cli.crawl(executor, source(), work, 1)

        assert started == [1, 2, 3, 4]

    def test_empty(self):
        with ThreadPoolExecutor(max_workers=2) as executor:
            cli.crawl(executor, [], lambda item: {item}, 2)

    def test_error_propagates(self):
        def work(item):
            raise BetterleaksError("boom")

        with (
            ThreadPoolExecutor(max_workers=2) as executor,
            pytest.raises(BetterleaksError, match="boom"),
        ):
            cli.crawl(executor, ["a"], work, 2)


class TestFormatSecret:
    def test_includes_domain_rule_and_matches(self):
        secret = Secret(rule="AWS Key", matches=["abc", "def"])

        line = cli.format_secret("example.com", secret)

        assert "example.com" in line
        assert "AWS Key" in line
        assert line.endswith(" abc, def")

    def test_truncates_matches(self, monkeypatch):
        monkeypatch.setattr(settings, "output_limit", 50)
        secret = Secret(rule="rule", matches=["x" * 400])

        line = cli.format_secret("example.com", secret)

        assert line.endswith(" " + "x" * settings.output_limit)


class TestMain:
    def test_missing_binary_exits_before_lookup(
        self, monkeypatch, requests_mock
    ):
        monkeypatch.setattr(
            settings, "betterleaks_binary", "no-such-betterleaks-binary"
        )

        with pytest.raises(SystemExit, match="not found"):
            cli.main(["-u", "example.com"])

        assert requests_mock.call_count == 0

    def test_timeout_overrides_setting(
        self, monkeypatch, betterleaks_found, scanned
    ):
        monkeypatch.setattr(settings, "timeout", 2.5)

        cli.main(["-u", "example.com", "-t", "9", "--no-subdomains"])

        assert settings.timeout == 9

    def test_headers_override_setting(
        self, monkeypatch, betterleaks_found, scanned
    ):
        monkeypatch.setattr(settings, "headers", {})

        cli.main(["-u", "example.com", "-H", "X-Test: 1", "--no-subdomains"])

        assert settings.headers == {"X-Test": "1"}

    def test_confidence_overrides_setting(
        self, monkeypatch, betterleaks_found, scanned
    ):
        monkeypatch.setattr(settings, "betterleaks_confidence", None)

        cli.main(["-u", "example.com", "-C", "medium", "--no-subdomains"])

        assert settings.betterleaks_confidence == "medium"

    def test_invalid_confidence_rejected(self):
        with pytest.raises(SystemExit):
            cli.main(["-u", "example.com", "-C", "bogus"])

    def test_download_threads_passed_to_scan(
        self, monkeypatch, betterleaks_found
    ):
        received = []
        monkeypatch.setattr(
            cli,
            "scan_domain",
            lambda domain, download_threads, **_: (
                received.append(download_threads) or set()
            ),
        )

        cli.main(["-u", "example.com", "-d", "8", "--no-subdomains"])

        assert received == [8]

    def test_scans_given_domain(self, betterleaks_found, scanned):
        cli.main(["--url", "https://Example.com/path", "--no-subdomains"])

        assert scanned == ["example.com"]

    def test_scans_every_subdomain(
        self, betterleaks_found, scanned, requests_mock
    ):
        requests_mock.post(
            settings.subdomains_api_url,
            json={"domains": [{"domain": "a.example.com"}]},
        )

        cli.main(["-u", "example.com", "-c", "2"])

        assert scanned == ["a.example.com"]

    def test_betterleaks_error_exits(self, monkeypatch, betterleaks_found):
        def fail(domain, **_):
            raise BetterleaksError("betterleaks exploded")

        monkeypatch.setattr(cli, "scan_domain", fail)

        with pytest.raises(SystemExit, match="betterleaks exploded"):
            cli.main(["-u", "example.com", "--no-subdomains"])

    def test_lookup_failure_exits(
        self, betterleaks_found, scanned, requests_mock
    ):
        requests_mock.post(settings.subdomains_api_url, status_code=429)

        with pytest.raises(SystemExit, match="lookup failed"):
            cli.main(["-u", "example.com"])

    def test_prints_secrets(
        self, monkeypatch, betterleaks_found, requests_mock, capsys
    ):
        requests_mock.get("https://example.com/", exc=requests.ConnectionError)
        requests_mock.get("http://example.com/", exc=requests.ConnectionError)
        monkeypatch.setattr(
            cli,
            "get_secrets",
            lambda path: [Secret(rule="AWS Key", matches=["abc"])],
        )

        cli.main(["-u", "example.com", "--no-subdomains"])

        output = capsys.readouterr().out
        assert "example.com" in output
        assert "AWS Key" in output
        assert "abc" in output
