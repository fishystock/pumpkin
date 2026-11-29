import argparse
import tempfile
from collections import deque
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import (
    FIRST_COMPLETED,
    Executor,
    Future,
    ThreadPoolExecutor,
    wait,
)
from functools import partial
from urllib.parse import urlsplit

from termcolor import colored
from tqdm import tqdm

from pumpkin.betterleaks import (
    BetterleaksError,
    Secret,
    get_installation_path,
    get_secrets,
)
from pumpkin.bundles import (
    SeenBundles,
    create_session,
    fetch_bundle,
    get_bundles,
)
from pumpkin.settings import settings
from pumpkin.subdomains import (
    SubdomainLookupError,
    get_bundle_subdomains,
    get_subdomains,
)


def parse_domain(target: str) -> str:
    if "://" not in target:
        target = f"//{target}"

    try:
        hostname = urlsplit(target).hostname
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error

    if not hostname:
        raise argparse.ArgumentTypeError(f"no hostname in {target!r}")

    return hostname


def parse_header(header: str) -> tuple[str, str]:
    name, separator, value = header.partition(":")
    name = name.strip()

    if not separator or not name:
        raise argparse.ArgumentTypeError(
            f"expected 'Name: value', got {header!r}"
        )

    return name, value.strip()


def parse_arguments(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="pumpkin",
        description="find secrets in javascript.",
    )
    parser.add_argument(
        "-u",
        "--url",
        dest="domain",
        required=True,
        type=parse_domain,
        help="target domain or url to scan",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        help="request timeout in seconds",
    )
    parser.add_argument(
        "-a",
        "--user-agent",
        help="user agent header sent with every request",
    )
    parser.add_argument(
        "-H",
        "--header",
        dest="headers",
        action="append",
        type=parse_header,
        help="extra 'Name: value' header sent to targets, repeatable",
    )
    parser.add_argument(
        "-C",
        "--confidence",
        choices=["low", "medium", "high"],
        help="minimum betterleaks confidence to report, medium drops "
        "generic rules",
    )
    parser.add_argument(
        "-s",
        "--subdomains",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="scan discovered subdomains",
    )
    parser.add_argument(
        "-c",
        "--threads",
        type=int,
        default=1,
        help="number of domains to scan concurrently",
    )
    parser.add_argument(
        "-d",
        "--download-threads",
        type=int,
        default=4,
        help="concurrent javascript downloads per domain",
    )

    return parser.parse_args(argv)


def label(text: str, background: str) -> str:
    return colored(f" {text} ", "black", background, attrs=["bold"])


def format_secret(domain: str, secret: Secret) -> str:
    content = ", ".join(secret.matches)

    return (
        f"{label(domain, 'on_yellow')}{label(secret.rule, 'on_green')}"
        f" {content[: settings.output_limit]}"
    )


def crawl(
    executor: Executor,
    items: Iterable[str],
    work: Callable[[str], set[str]],
    limit: int,
) -> None:
    source = iter(items)
    queue: deque[str] = deque()
    seen: set[str] = set()
    pending: set[Future[set[str]]] = set()

    try:
        while True:
            while len(pending) < limit and (
                item := queue.popleft() if queue else next(source, None)
            ):
                if item not in seen:
                    seen.add(item)
                    pending.add(executor.submit(work, item))

            if not pending:
                return

            done, pending = wait(pending, return_when=FIRST_COMPLETED)

            for future in done:
                queue.extend(future.result() - seen)
    except BaseException:
        executor.shutdown(wait=True, cancel_futures=True)
        raise


def scan_domain(
    domain: str,
    root: str,
    discover: bool,
    status: tqdm,
    download_threads: int,
    seen: SeenBundles,
) -> set[str]:
    status.set_description_str(
        colored(f"scanning {domain}", "yellow", attrs=["bold"])
    )

    with tempfile.TemporaryDirectory() as directory:
        with (
            create_session() as session,
            ThreadPoolExecutor(max_workers=download_threads) as executor,
        ):
            crawl(
                executor,
                get_bundles(session, domain),
                partial(
                    fetch_bundle,
                    session,
                    domain=domain,
                    directory=directory,
                    seen=seen,
                ),
                download_threads,
            )

        for secret in get_secrets(directory):
            status.write(format_secret(domain, secret))

        if not discover:
            return set()

        return get_bundle_subdomains(directory, root)


def main(argv: Sequence[str] | None = None) -> None:
    arguments = parse_arguments(argv)

    if arguments.timeout is not None:
        settings.timeout = arguments.timeout

    if arguments.user_agent is not None:
        settings.user_agent = arguments.user_agent

    if arguments.headers is not None:
        settings.headers = dict(arguments.headers)

    if arguments.confidence is not None:
        settings.betterleaks_confidence = arguments.confidence

    try:
        get_installation_path()
    except BetterleaksError as error:
        raise SystemExit(str(error)) from error

    seen = SeenBundles()

    with (
        tqdm(bar_format="{desc}", dynamic_ncols=True) as status,
        ThreadPoolExecutor(max_workers=arguments.threads) as executor,
    ):
        try:
            crawl(
                executor,
                get_subdomains(arguments.domain)
                if arguments.subdomains
                else [arguments.domain],
                partial(
                    scan_domain,
                    root=arguments.domain,
                    discover=arguments.subdomains,
                    status=status,
                    download_threads=arguments.download_threads,
                    seen=seen,
                ),
                arguments.threads,
            )
        except (BetterleaksError, SubdomainLookupError) as error:
            raise SystemExit(str(error)) from error

        status.set_description_str(
            colored(
                f"finished scanning {arguments.domain}",
                "yellow",
                attrs=["bold"],
            )
        )
