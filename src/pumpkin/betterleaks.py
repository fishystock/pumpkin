import json
import shutil
import subprocess
from typing import Any

from pydantic import BaseModel, ValidationError, model_validator

from pumpkin.settings import settings


class BetterleaksError(Exception):
    pass


class Secret(BaseModel):
    rule: str
    matches: list[str]

    @model_validator(mode="before")
    @classmethod
    def flatten(cls, data: Any) -> Any:
        if not isinstance(data, dict) or "RuleID" not in data:
            return data

        return {"rule": data["RuleID"], "matches": [data["Secret"]]}


def get_installation_path() -> str:
    if path := shutil.which(settings.betterleaks_binary):
        return path

    raise BetterleaksError(
        f"'{settings.betterleaks_binary}' binary is not found in your path."
    )


def parse_secrets(output: bytes) -> list[Secret]:
    try:
        return [Secret.model_validate(i) for i in json.loads(output) or []]
    except (ValueError, TypeError, KeyError, ValidationError) as error:
        raise BetterleaksError(
            f"unexpected betterleaks output: {error}"
        ) from error


def build_command(path: str) -> list[str]:
    command = [
        get_installation_path(),
        "dir",
        path,
        "--no-banner",
        "--log-level",
        "error",
        "--report-format",
        "json",
        "--report-path",
        "-",
    ]

    if settings.betterleaks_confidence:
        command.extend(["--confidence", settings.betterleaks_confidence])

    return command


def get_secrets(path: str) -> list[Secret]:
    try:
        completed = subprocess.run(
            build_command(path),
            capture_output=True,
            check=False,
            timeout=settings.betterleaks_timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise BetterleaksError(
            f"betterleaks timed out scanning {path}"
        ) from error

    if completed.returncode not in (0, 1) or (
        completed.returncode == 1 and not completed.stdout.strip()
    ):
        message = completed.stderr.decode("utf-8", errors="replace").strip()
        raise BetterleaksError(
            f"betterleaks exited with {completed.returncode}: {message}"
        )

    return parse_secrets(completed.stdout)
