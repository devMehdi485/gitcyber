"""Remote ``curl … | sh`` one-liners, and the official installers they may come from.

Piping a download to a shell runs whatever the server sends. A few projects publish such a one-liner as their install
method (rustup, uv, Bun, Docker, nvm …), so a GitHub workflow that runs one of them is downgraded to low and an agent
file that tells the agent to run one is not reported. That exception is decided on the download itself, never on the
raw text of the line:

* every curl/wget command on the line must fetch only HTTPS URLs whose hostname is exactly an official installer (on a
  shared host such as raw.githubusercontent.com, also under that project's own path);
* the command may only use options that cannot send the fetch elsewhere or weaken TLS (no ``-k``, ``--resolve``,
  ``--connect-to``, proxy, custom CA, config file, extra header …);
* no shell expansion (``$VAR``, ``$(…)``, backticks) may take part in the command;
* the file must not set curl/wget configuration or CA files that would redirect or intercept the download.

A domain named in a comment, inside a longer hostname, in the userinfo or after the pipe therefore excuses nothing.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Optional

# hostname -> path prefixes ("" for the whole host). Hostnames match exactly: no subdomain is trusted implicitly.
OFFICIAL_INSTALLERS: dict[str, tuple[str, ...]] = {
    "sh.rustup.rs": ("",),
    "astral.sh": ("",),
    "bun.sh": ("",),
    "omp.sh": ("",),
    "cli.sentry.dev": ("",),
    "get.docker.com": ("",),
    "brew.sh": ("",),
    "claude.ai": ("",),
    "deb.nodesource.com": ("",),
    "install.python-poetry.org": ("",),
    # Anyone can publish on raw.githubusercontent.com: only these projects' own repositories count.
    "raw.githubusercontent.com": ("/nvm-sh/nvm/", "/homebrew/install/"),
}

# `| sh`, `| bash -s`, `| sudo -E bash -`, `| /bin/sh`, `| /usr/bin/env bash`. `||` and an escaped `\|` (a literal
# character in a shell, a table cell in Markdown) are not pipes.
TO_SHELL = (
    r"(?<![|\\])\|(?!\|)\s*(?:sudo\s+(?:-\S+\s+)*)?(?:(?:/usr)?/bin/env\s+|env\s+)?(?:(?:/usr)?/bin/)?"
    r"(?:ba|z|da|k)?sh\b"
)
_TO_SHELL_RE = re.compile(TO_SHELL, re.IGNORECASE)


class ThenToShell:
    """`<start> … | sh` within one line (or one span), as the regex `start[^\\n]*?| sh` would find it, in one pass.

    That regex retries from every `start` on a line and scans to its end each time: a long line repeating `curl `
    costs the square of its length (16 s for 150 KB). Here the first `start` of a span decides for the whole span,
    since any later one can only reach the same pipes, and the next pipe found is reused until a start passes it."""

    def __init__(self, start: str, stops: str = "\n") -> None:
        self._start = re.compile(start, re.IGNORECASE)
        self._stops = stops

    def search(self, text: str) -> Optional[re.Match[str]]:
        pos, pipe = 0, None
        while True:
            start = self._start.search(text, pos)
            if start is None:
                return None
            if pipe is None or pipe.start() < start.end():
                pipe = _TO_SHELL_RE.search(text, start.end())
                if pipe is None:
                    return None  # no pipe after this start, so none after any later one
            ends = [i for i in (text.find(c, start.end()) for c in self._stops) if i != -1]
            span_end = min(ends) if ends else len(text)
            if pipe.start() < span_end:
                return pipe
            pos = span_end + 1


PIPE_TO_SHELL_RE = ThenToShell(r"\b(?:curl|wget)\b")
# Markdown: the download and the pipe must sit in the same code span.
MD_PIPE_TO_SHELL_RE = ThenToShell(r"\b(?:curl|wget)\b", "\n`")

# Every "curl"/"wget" the pipe-to-shell rule may key on (not "libcurl", ".curlrc" or "go-wget").
_FETCH_RE = re.compile(r"(?<![\w.-])(curl|wget)\b(?:\.exe(?=\s|$))?", re.IGNORECASE)
# The tool's name in a sentence or a code span: "curl:", "curl,", "`curl`". Run as a command, it fetches nothing.
_MENTION_END_RE = re.compile(r"[:,.;!?)`]*(?:\s|$)")

# Settings that change where curl/wget fetch from or which certificates they trust, wherever the file sets them.
_FETCH_TAMPERING_RE = re.compile(
    r"\.curlrc\b|\bCURL_HOME\b|\.wgetrc\b|\bWGETRC\b|\bCURL_CA_BUNDLE\b|\bSSL_CERT_(?:FILE|DIR)\b",
    re.IGNORECASE,
)

_HTTPS_URL_RE = re.compile(r"https://([a-z0-9.-]+)(?::443)?(/[^\s\\]*)?", re.IGNORECASE)
_REDIRECT_RE = re.compile(r"\d?>>?(?:/dev/null|&\d)")
_NUM = r"\d+(?:\.\d+)?"


@dataclass(frozen=True)
class _Options:
    """Options a fetch may use: flags without a value, and options whose value must match a pattern."""

    flags: frozenset[str]
    short_flags: str
    valued: dict[str, str] = field(default_factory=dict)


_CURL = _Options(
    flags=frozenset(
        {
            "--fail", "--fail-with-body", "--silent", "--show-error", "--location", "--compressed", "--verbose",
            "--tlsv1", "--tlsv1.0", "--tlsv1.1", "--tlsv1.2", "--tlsv1.3", "--http1.1", "--http2",
            "--retry-connrefused", "--retry-all-errors", "--no-progress-meter", "--progress-bar",
        }
    ),
    short_flags="fsSLqv#",
    valued={
        "--proto": r"[=+\-a-z0-9,]+",
        "--proto-redir": r"[=+\-a-z0-9,]+",
        "--retry": _NUM,
        "--retry-delay": _NUM,
        "--retry-max-time": _NUM,
        "--max-time": _NUM,
        "--connect-timeout": _NUM,
        "--output": "-",
        "-o": "-",
        "-m": _NUM,
    },
)
_WGET = _Options(
    flags=frozenset({"--quiet", "--no-verbose", "-nv", "--https-only"}),
    short_flags="q",
    valued={
        "-O": "-",
        "--output-document": "-",
        "-t": _NUM,
        "--tries": _NUM,
        "-T": _NUM,
        "--timeout": _NUM,
        "--secure-protocol": r"[a-z0-9_]+",
    },
)

# Words that, right after "curl"/"wget", mean the line is talking about the tool rather than running it.
_PROSE_WORDS = frozenset(
    "a an and are as can command first for from if in install installed is it not on or run the then to "
    "use using via which will with".split()
)
_URLISH_CHARS = re.compile(r"[./:@$`'\"\\]")
_CLEAN_ENDS = frozenset({"|", ";", "&", ")", ""})


def _shell_chars(line: str) -> Iterator[tuple[int, str, bool]]:
    """(index, character, starts a word) for every character the shell reads as syntax.

    Characters inside '…', "…" and $'…' quotes and escaped characters are skipped, except a command substitution
    (backtick or `$(`) inside double quotes, which still runs. When in doubt the scanner keeps a character as syntax,
    so that a misread can only make it see more code, never hide some.
    """
    quote: str | None = None
    word_start = True
    i = 0
    while i < len(line):
        c = line[i]
        if quote == "'":
            if c == "'":
                quote = None
        elif quote is not None:  # "…" or $'…': a backslash escapes the next character
            if c == "\\":
                i += 1
            elif c == quote[-1]:
                quote = None
            elif quote == '"' and (c == "`" or line.startswith("$(", i)):
                yield i, c, False
        elif line.startswith("$'", i):
            quote = "$'"
            i += 1
            word_start = False
        elif c in "'\"":
            quote = c
            word_start = False
        elif c == "\\":
            i += 1
            word_start = False
        else:
            yield i, c, word_start
            word_start = c.isspace()
        i += 1


def strip_shell_comment(line: str) -> str:
    """The line without its trailing shell (or YAML) comment: a `#` that starts a word outside quotes."""
    for i, c, word_start in _shell_chars(line):
        if c == "#" and word_start:
            return line[:i].rstrip()
    return line


def has_command_separator(line: str) -> bool:
    """Whether the line chains another command (`;`, `&&`, `||`, `|`, `$(…)`, backticks) outside quotes."""
    return any(c in ";|&`" or line.startswith("$(", i) for i, c, _ in _shell_chars(line))


def _command_words(text: str, start: int, limit: int) -> tuple[list[str], str]:
    """Shell words of the command that starts at `start`, and what ended it ("" at the end of the text).

    The end is a control operator or `)`; a backtick, an opening parenthesis or an unbalanced quote is returned as
    such so that the caller can refuse the command.
    """
    words: list[str] = []
    cur: list[str] = []
    in_word = False
    quote: str | None = None
    i = start
    end = ""
    while i < limit:
        c = text[i]
        if quote == "'":
            if c == "'":
                quote = None
            else:
                cur.append(c)
        elif quote == '"':
            if c == '"':
                quote = None
            elif c == "\\" and i + 1 < limit and text[i + 1] in '"\\$`':
                i += 1
                cur.append(text[i])
            else:
                cur.append(c)
        elif c in "'\"":
            quote = c
            in_word = True
        elif c == "\\" and i + 1 < limit:
            i += 1
            cur.append(text[i])
            in_word = True
        elif c.isspace():
            if in_word:
                words.append("".join(cur))
                cur, in_word = [], False
        elif c in "|;&)`(\n":
            end = c
            break
        else:
            cur.append(c)
            in_word = True
        i += 1
    if quote:
        end = "unbalanced quote"
    if in_word:
        words.append("".join(cur))
    return words, end


def _option_words(spec: _Options, word: str, nxt: str | None) -> int | None:
    """How many words an allowed option takes (1 or 2), or None when the option is not allowed."""

    def value_ok(name: str, value: str | None) -> bool:
        return value is not None and re.fullmatch(spec.valued[name], value, re.IGNORECASE) is not None

    if word in spec.flags:
        return 1
    if word.startswith("--"):
        name, eq, value = word.partition("=")
        if name not in spec.valued:
            return None
        if eq:
            return 1 if value_ok(name, value) else None
        return 2 if value_ok(name, nxt) else None
    body = word[1:]
    for k, ch in enumerate(body):
        if ch in spec.short_flags:
            continue
        name = "-" + ch
        if name not in spec.valued:
            return None
        rest = body[k + 1 :]
        if rest:
            return 1 if value_ok(name, rest) else None
        return 2 if value_ok(name, nxt) else None
    return 1


def official_installer_url(word: str) -> bool:
    """Whether `word` is an HTTPS URL served by an official installer."""
    m = _HTTPS_URL_RE.fullmatch(word)
    if not m:
        return False
    host = m.group(1).lower().rstrip(".")
    prefixes = OFFICIAL_INSTALLERS.get(host)
    if not prefixes:
        return False
    if "" in prefixes:
        return True
    path = (m.group(2) or "/").split("?", 1)[0].split("#", 1)[0].lower()
    # curl resolves dot segments and servers may decode %2e or %2f: neither may move the path out of the project.
    if "%" in path or any(seg in (".", "..") for seg in path.split("/")):
        return False
    return any(path.startswith(prefix) for prefix in prefixes)


def _official_fetch(tool: str, words: list[str], end: str) -> bool:
    if end not in _CLEAN_ENDS:
        return False
    spec = _CURL if tool == "curl" else _WGET
    urls = 0
    i = 0
    while i < len(words):
        word = words[i]
        if "$" in word or "`" in word:
            return False
        if _REDIRECT_RE.fullmatch(word):
            i += 1
            continue
        if word.startswith("-") and word != "-":
            taken = _option_words(spec, word, words[i + 1] if i + 1 < len(words) else None)
            if taken is None:
                return False
            i += taken
            continue
        if not official_installer_url(word):
            return False
        urls += 1
        i += 1
    return urls > 0


def _is_prose(words: list[str]) -> bool:
    """`curl or wget …`, `curl is installed`: the tool's name in a sentence. Nothing in it could be fetched."""
    if not words or words[0].lower().rstrip(",.:;!?") not in _PROSE_WORDS:
        return False
    # Sentence punctuation ("wget:", "installed,") is not part of a host; a dot or colon inside a word may be.
    return not any(w.startswith("-") or _URLISH_CHARS.search(w.rstrip(",.:;!?")) for w in words)


def _inside_url(code: str, pos: int) -> bool:
    """Whether `pos` falls inside a URL word, e.g. the "curl" of https://example.com/curl/install.sh."""
    start = max(code.rfind(c, 0, pos) for c in " \t'\"`(") + 1
    return "://" in code[start:pos]


def official_pipe_to_shell(code: str, file_content: str = "") -> bool:
    """Whether every curl/wget command in `code` fetches only from official installers (see the module docstring).

    `code` is the line with its comment already removed; `file_content` is the whole file, checked for settings
    that would redirect or intercept the download.
    """
    if _FETCH_TAMPERING_RE.search(code) or _FETCH_TAMPERING_RE.search(file_content):
        return False
    fetches = [m for m in _FETCH_RE.finditer(code) if not _inside_url(code, m.start())]
    checked = 0
    for n, m in enumerate(fetches):
        if m.end() < len(code) and not code[m.end()].isspace():
            if _MENTION_END_RE.match(code, m.end()):
                continue
            # `curl"" …`, `curl$X …`: the shell still runs curl, with arguments this parser does not read.
            return False
        limit = fetches[n + 1].start() if n + 1 < len(fetches) else len(code)
        words, end = _command_words(code, m.end(), limit)
        if _is_prose(words):
            continue
        if not _official_fetch(m.group(1).lower(), words, end):
            return False
        checked += 1
    return checked > 0
