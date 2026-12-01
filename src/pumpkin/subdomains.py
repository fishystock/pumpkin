import os
import re
from collections.abc import Buffer, Iterator
from functools import partial

import requests
from pydantic import BaseModel

from pumpkin.bundles import search_file
from pumpkin.settings import settings


class SubdomainLookupError(Exception):
    pass


class DomainRecord(BaseModel):
    domain: str


class SubdomainPage(BaseModel):
    domains: list[DomainRecord]
    next_page_state: str | None = None


def fetch_page(
    session: requests.Session, domain: str, state: str
) -> SubdomainPage:
    try:
        response = session.post(
            settings.subdomains_api_url,
            headers={
                "Accept": "application/json",
                "User-Agent": settings.user_agent,
            },
            json={
                "domain": domain,
                "page_state": state,
                "limit": settings.subdomains_page_size,
            },
            timeout=settings.timeout,
        )
        response.raise_for_status()

        return SubdomainPage.model_validate(response.json())
    except (requests.RequestException, ValueError) as error:
        raise SubdomainLookupError(
            f"lookup failed for {domain}: {error}"
        ) from error


def get_subdomains(domain: str) -> Iterator[str]:
    seen_states: set[str] = set()
    state: str | None = ""

    with requests.Session() as session:
        while state is not None and state not in seen_states:
            seen_states.add(state)
            page = fetch_page(session, domain, state)

            for record in page.domains:
                yield record.domain

            state = page.next_page_state


def find_subdomains(data: Buffer, domain: str) -> set[str]:
    pattern = re.compile(
        rb"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
        + re.escape(domain.encode())
        + rb")(?![\w-]|\.\w)",
        re.IGNORECASE,
    )

    return {match.decode().lower() for match in pattern.findall(data)}


def get_bundle_subdomains(directory: str, domain: str) -> set[str]:
    search = partial(find_subdomains, domain=domain)
    subdomains: set[str] = set()

    for entry in os.scandir(directory):
        subdomains |= search_file(entry.path, search)

    return subdomains
