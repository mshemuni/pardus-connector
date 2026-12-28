"""Running the packaged tools, such as ``kinit``, ``ldapsearch`` and Samba's ``net``."""

import os
import subprocess
from collections.abc import Callable, Mapping

from pardus_connector.enrollment import utils
from pardus_connector.enrollment.utils import Fixer
from pardus_connector.errors import CommandFailed

# Runs a command with extra environment variables and returns its output. Raises ``CommandFailed``.
Runner = Callable[[list[str], Mapping[str, str]], str]


def run_tool(
    command: list[str], variables: Mapping[str, str], stdin: str = "", timeout: float | None = None
) -> str:
    """Run a command without a shell, in English and for a limited time. ``stdin`` is for what must not be an argument."""
    timeout = utils.TOOL_TIMEOUT if timeout is None else timeout
    environment = {name: value for name, value in os.environ.items() if name != "LANGUAGE"}
    try:
        process = subprocess.run(
            command, input=stdin, capture_output=True, encoding="utf-8", errors="replace",
            env=environment | {"LC_ALL": "C.UTF-8"} | dict(variables), timeout=timeout, check=False,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        raise CommandFailed(
            command=" ".join(command), status=utils.SHELL_TIMED_OUT, output=f"no answer within {timeout:g} seconds"
        ) from None
    except OSError as error:
        raise CommandFailed(command=" ".join(command), status=utils.SHELL_NOT_STARTED, output=error.strerror or str(error)) from None
    if process.returncode != 0:
        output = Fixer.to_line(process.stderr) or Fixer.to_line(process.stdout)
        raise CommandFailed(command=" ".join(command), status=process.returncode, output=output)
    return process.stdout
