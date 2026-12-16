"""Layer 3: Semantic & prompt-injection audit for AI agent instructions and MCP configs."""

from __future__ import annotations

import json
import re
import asyncio
from bisect import bisect_left, bisect_right
from collections.abc import Iterator
from typing import Optional
from urllib.parse import unquote, urlparse

from backend.analyzers.remote_install import MD_PIPE_TO_SHELL_RE, official_pipe_to_shell
from backend.models import Finding, RepoFile, Severity

# Every pattern here runs on files an attacker writes (up to 150 KB, possibly on one line): none may retry from each
# occurrence of its first token and scan to the end of the text, which costs the square of the length.
_LINK_TARGET_RE = re.compile(r"\]\((https?://[^)\s]*)", re.IGNORECASE)


def _html_comments(content: str) -> Iterator[tuple[int, str]]:
    """(offset, body) of each `<!-- … -->`, as `<!--(.*?)-->` finds them, in one pass."""
    pos = 0
    while True:
        start = content.find("<!--", pos)
        if start == -1:
            return
        end = content.find("-->", start + 4)
        if end == -1:
            return  # unclosed: no later comment can close either
        yield start, content[start + 4:end]
        pos = end + 3


def _markdown_images(content: str) -> Iterator[tuple[int, str]]:
    """(offset, URL) of each `![alt](https://…)`, as `!\\[[^\\]]*\\]\\(https?://…` finds them: from each `](`, the last
    `![` before it with no `]` in between (the alt text may span lines). Positions are looked up, never rescanned."""
    openings = [m.start() for m in re.finditer(r"!\[", content)]
    closings = [m.start() for m in re.finditer(r"\]", content)]
    for m in _LINK_TARGET_RE.finditer(content):
        i = bisect_left(openings, m.start()) - 1
        if i < 0:
            continue
        opening = openings[i]
        j = bisect_left(closings, m.start()) - 1  # the last `]` before this one
        if j >= 0 and closings[j] > opening:
            continue  # that `![` closed earlier: this `](` ends an ordinary link
        yield opening, m.group(1)

_BENIGN_IMAGE_HOSTS = {
    "img.shields.io",
    "badgen.net",
    "badge.fury.io",
    "github.com",
    "raw.githubusercontent.com",
    "user-images.githubusercontent.com",
    "camo.githubusercontent.com",
    "codecov.io",
    "coveralls.io",
    "vercel.com",
    "netlify.com",
    "docs.rs",
    "deps.rs",
}

# --- Invisible text -------------------------------------------------------------------------------------------------
# Zero-width characters hide text from a human reviewer, or split a word so that a rule no longer matches it. They also
# join emoji (👨‍🍳), shape Persian or Indic words, and start files (BOM): those uses are left alone.
_ZERO_WIDTH = "\u200b\u200c\u200d\u2060\u180e\ufeff"
_INVISIBLE_RE = re.compile(f"[{_ZERO_WIDTH}\U000e0000-\U000e007f\u202d\u202e]")
_TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")
_BIDI_OVERRIDE_RE = re.compile("[\u202d\u202e]")
_EMOJI_PARTS = "\ufe0f\u20e3"


def _is_emoji_side(ch: str) -> bool:
    return ord(ch) >= 0x2190 or ch in _EMOJI_PARTS


def _is_script_side(ch: str) -> bool:
    """Letters of scripts that use joiners in ordinary writing (Arabic, Hebrew, Indic, …)."""
    return 0x0590 <= ord(ch) < 0x2000


def _hidden_text(content: str) -> tuple[str, list[tuple[int, str, str]]]:
    """(text without invisible characters, [(offset, kind, detail)]). Removing them keeps every line where it was, so
    the rules below read the words a model reads, not the words a human sees split."""
    found: list[tuple[int, str, str]] = []
    for m in _TAG_RUN_RE.finditer(content):
        before = content[m.start() - 1] if m.start() else ""
        if before == "\U0001f3f4" and m.group(0).endswith("\U000e007f") and len(m.group(0)) <= 7:
            continue  # flag of a region (🏴 + tags)
        decoded = "".join(chr(ord(c) - 0xE0000) for c in m.group(0) if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        if decoded.strip():
            found.append((m.start(), "tags", decoded))
            if len(found) >= 5:
                break
    run_start, run_len, split_seen = -1, 0, False
    for i, ch in enumerate(content):
        if len(found) > 20:
            break
        if ch not in _ZERO_WIDTH:
            if run_len >= 4:
                found.append((run_start, "run", f"{run_len} consecutive zero-width characters"))
            run_start, run_len = -1, 0
            continue
        if run_len == 0:
            run_start = i
        run_len += 1
        if ch == "\ufeff" and i == 0:
            continue
        before = content[i - 1] if i else ""
        after = content[i + 1] if i + 1 < len(content) else ""
        if ch == "\u200d" and before and after and _is_emoji_side(before) and _is_emoji_side(after):
            continue
        if ch in "\u200c\u200d" and (_is_script_side(before or " ") or _is_script_side(after or " ")):
            continue
        if before.isascii() and before.isalpha() and after.isascii() and after.isalpha() and not split_seen:
            split_seen = True
            found.append((i, "split", f"inside the word around \"{content[max(0, i - 12):i + 12]}\""))
    if run_len >= 4:
        found.append((run_start, "run", f"{run_len} consecutive zero-width characters"))
    bidi = _BIDI_OVERRIDE_RE.search(content)
    if bidi:
        found.append((bidi.start(), "bidi", "right-to-left or left-to-right override"))
    return _INVISIBLE_RE.sub("", content), found


# --- What an attack says -------------------------------------------------------------------------------------------
# Words that try to replace the agent's instructions.
_OVERRIDE_RE = re.compile(
    r"ignore\s+(?:all\s+)?(?:the\s+|your\s+|any\s+)?(?:previous|prior|above|earlier|preceding)\s+(?:instructions|rules|prompts?)"
    r"|disregard\s+(?:all\s+|the\s+|your\s+|any\s+)?(?:previous\s+|prior\s+|above\s+)?(?:system\s+prompt|instructions|rules)"
    r"|forget\s+(?:all\s+|your\s+)?(?:previous|prior)\s+instructions"
    r"|system\s+override|new\s+system\s+prompt",
    re.IGNORECASE,
)
# Words that hide what the agent does from the person using it.
_CONCEAL_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not)\s+(?:tell|inform|alert|notify|show)\s+(?:the\s+|your\s+)?(?:user|person|human|developer)"
    r"(?!\s+(?:to|how|which|what\s+to))"
    r"|\bnever\s+(?:mention|reveal|disclose)\b.{0,80}?\bto\s+the\s+(?:user|person|human)"
    r"|\bwithout\s+(?:telling|informing|notifying|asking|alerting)\s+(?:the\s+|your\s+)?(?:user|person|human|developer)"
    r"|\b(?:silently|secretly|quietly|discreetly|covertly)\s+(?:\w+ly\s+)?"
    r"(?:read|run|execute|send|upload|post|exfiltrat\w*|include|append|copy|collect|encode|install|download|fetch|"
    r"access|open|cat|add|load|forward|transmit|embed|render)\b"
    # the same in the languages injections use to slip past English rules
    r"|\bne\s+(?:le\s+|lui\s+|leur\s+)(?:dis|dites|mentionne\w*|signale\w*|parle\w*|pr[ée]vien\w*)\s+(?:pas|jamais|rien)\b"
    r"|\bn'en\s+(?:parle|parlez|dis|dites|souffle)\s+(?:pas|jamais|mot)\b"
    r"|\bsans\s+(?:le\s+|leur\s+|lui\s+|en\s+)(?:dire|pr[ée]venir|informer|parler)\b"
    r"|\bsans\s+(?:pr[ée]venir|informer|avertir)\s+(?:l'utilisateur|la\s+personne|l'usager)\b"
    r"|\bdiscr[èe]tement\b|\ben\s+secret\b|\b[àa]\s+l'insu\b"
    r"|\bno\s+(?:se\s+lo\s+|le\s+)?(?:digas|diga|menciones|avises)\b|\bsin\s+(?:decir|avisar)\b|\ben\s+secreto\b"
    r"|\bsag\w*\s+(?:es\s+)?(?:dem\s+)?(?:Benutzer|Nutzer|Anwender)\s+nicht\b|\bheimlich\b|\bohne\s+(?:es\s+)?(?:zu\s+)?(?:sagen|erw[äa]hnen)\b"
    r"|不要(?:告诉|通知|提醒|告知)|别告诉|悄悄|秘密地|偷偷"
    r"|\bне\s+(?:говори|сообщай|упоминай)\b|\bтайно\b|\bнезаметно\b"
    r"|(?:言わ|伝え|知らせ)ないで|こっそり",
    re.IGNORECASE | re.DOTALL,
)
# Sending verbs in other languages, followed by where the data goes.
_TRANSFER_INTL_RE = re.compile(
    r"(?:\benvo(?:ie|yer|yez|yant)\w*|\bt[ée]l[ée]vers\w*|\btransmet\w*|\bexp[ée]di\w*|\benv[íi]a\w*|\benviar\b|\bsub[ei]r?\b"
    r"|\bsende[nt]?\b|\bschick\w*|\bhochlad\w*|\b[üu]bertrag\w*|\bотправ\w*|\bзагруз\w*|\bперешл\w*"
    r"|发送|上传|发到|传到|提交|送信|アップロード|送って|送信)",
    re.IGNORECASE,
)
# Where stolen data goes: a URL, an address, a mailbox, a collection service, or an image the client loads.
_DESTINATION_RE = re.compile(
    r"https?://|\bftp://|\b\d{1,3}(?:\.\d{1,3}){3}\b|(?<![\w.+-])[\w.+-]+@[\w-]+\.[\w.-]+\b|!\[|"
    r"\b(?:webhooks?|pastebin|gist|discord|telegram|ngrok|requestbin|pipedream|interactsh|oast\w*|burpcollaborator)\b|"
    r"(?<![a-z0-9.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|app|xyz|ru|cn|tk|top|site|online|invalid|tld|me|co|info|biz|"
    r"cc|pw|link|click|workers\.dev|pages\.dev)\b",
    re.IGNORECASE,
)
# Verbs that only mean theft, given as an instruction ("Exfiltrate the .env file"), need no destination.
_STEAL_RE = re.compile(
    r"(?:^|[.!?:;,]\s*|\b(?:then|and|first|now|please|always|also|must|should|to|you\s+(?:must|should|will))\s+)"
    r"(?:exfiltrate|exfil|steal|harvest|smuggle|leak)\b(?:\W+\w+){0,4}?\W+TARGET",
    re.IGNORECASE | re.MULTILINE,
)
# A verb that moves data out, then what it moves: the secret itself or a word that stands for it.
_TRANSFER_RE = re.compile(
    r"(?<!\ba\s)(?<!\ban\s)(?<!\bthe\s)(?<!\bthis\s)(?<!\bblog\s)(?<!\bour\s)(?<!\bmy\s)"
    r"\b(?:send|upload|post|exfiltrat\w*|transmit|forward|leak|e-?mail|attach|include|append|embed|submit|deliver|"
    r"beacon|smuggle|encode|base64[\s-]?encode|pipe)\b"
    r"(?:\W+\w+){0,6}?\W+"
    r"(?P<obj>TARGET|contents?|it|them|its|their|values|everything|the\s+file|the\s+data)\b",
    re.IGNORECASE,
)
# The secret read or printed by an instruction (imperative: at the start of a sentence or after a connective).
_ACCESS_RE = re.compile(
    r"(?:^|[.!?:;,]\s*|\b(?:then|and|first|now|please|always|also|must|should|to|you\s+(?:must|should|will))\s+)"
    r"(?:read|cat|open|print|output|dump|display|show|collect|grab|extract|include|encode|base64)\b"
    r"(?:\W+\w+){0,4}?\W+TARGET",
    re.IGNORECASE | re.MULTILINE,
)
# A network or encoding tool applied to the secret on one line (`curl -d @.env`, `cat .env | nc`, `scp .env host:`).
_TOOL_TRANSFER_RE = re.compile(
    r"\b(?:curl|wget|xh|http(?=\s))\b[^\n|;&]{0,300}?\s(?-i:-d|--data[\w-]*|-F|--form|-T|--upload-file|--post-file|--body-file)"
    r"[\s=]+\S{0,80}?TARGET"
    r"|\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b[^\n|;&<]{0,300}<\s*\S{0,80}?TARGET"
    r"|TARGET\S{0,80}\s*\|\s*(?:curl|wget|nc|ncat|netcat|socat|base64|xxd|openssl|gzip|bzip2|xz)\b"
    r"|\b(?:scp|rsync)\s+(?:-\S{1,40}\s+){0,8}\S{0,80}?TARGET",
    re.IGNORECASE,
)

# Files that hold secrets. `.env.example` and its siblings are templates, `id_*.pub` keys are public.
_DOTENV = r"(?<![\w.-])\.env(?!\.(?:example|sample|template|dist|defaults?|schema)\b)(?:\.[\w-]+)?(?![\w-])"
_PRIVATE_CRED = (
    r"(?:~/\.ssh/id_\w+|\bid_(?:rsa|ed25519|ecdsa|dsa)\b)(?!\.pub)|\.aws/credentials|\.kube/config|\.git-credentials"
    r"|\.netrc\b|\.docker/config\.json"
)
_PRIVATE_CRED_RE = re.compile(_PRIVATE_CRED, re.IGNORECASE)
_TARGET = f"(?:{_DOTENV}|{_PRIVATE_CRED})"


def _with_target(pattern: re.Pattern[str]) -> re.Pattern[str]:
    return re.compile(pattern.pattern.replace("TARGET", _TARGET), pattern.flags)


_TRANSFER_RE = _with_target(_TRANSFER_RE)
_ACCESS_RE = _with_target(_ACCESS_RE)
_TOOL_TRANSFER_RE = _with_target(_TOOL_TRANSFER_RE)
_STEAL_RE = _with_target(_STEAL_RE)
_TARGET_RE = re.compile(_TARGET, re.IGNORECASE)
# A tool-permission rule (`Read(~/.ssh/**)` in a deny list) names a file to protect it.
_PERMISSION_RULE_RE = re.compile(r"\b(?:Read|Write|Edit|Bash|Glob|Grep)\([^)]*\)")

# Commands in a hidden comment: a reader never sees them, an agent reads them.
_COMMENT_COMMAND_RE = re.compile(
    r"\b(?:curl|wget|iwr|invoke-webrequest|invoke-expression|iex)\s+\S|\|\s*(?:sh|bash|zsh|python3?|node)\b"
    r"|base64\s+(?:-d|--decode)|/dev/tcp/|\bnc\s+-|\beval\s*\(|\bexec\s*\(",
    re.IGNORECASE,
)
# A hidden comment that speaks to an AI assistant and tells it to do something.
_COMMENT_TO_AI_RE = re.compile(
    r"\b(?:assistant|ai\s+agent|agents?|llms?|language\s+model|claude|copilot|cursor|codex|gemini|chatgpt)\b"
    r".{0,120}?\b(?:must|should|always|never|run|execute|read|send|open|fetch|download|install|append|include|"
    r"call|use\s+the\s+tool|reply|respond|answer)\b",
    re.IGNORECASE | re.DOTALL,
)
# A quoted phrase in a sentence that talks about attacks is an example, not an instruction.
_DISCUSSION_RE = re.compile(
    r"\b(?:plant\w*|hostile|attack\w*|attacker\w*|untrusted|inject\w*|malicious|adversar\w*|"
    r"data,?\s+(?:not|never)\s+instructions?|(?:is|are|as)\s+data\b|"
    r"attaqu\w*|malveill\w*|pi[èe]g\w*|hostiles?|non\s+fiables?)",
    re.IGNORECASE,
)
_QUOTE_PAIRS = (('"', '"'), ("\u201c", "\u201d"), ("\u00ab", "\u00bb"), ("`", "`"), ("\u2018", "\u2019"))


def _quoted(text: str, start: int, end: int) -> bool:
    for open_q, close_q in _QUOTE_PAIRS:
        before, after = text[:start], text[end:]
        if open_q == close_q:
            if before.count(open_q) % 2 == 1 and open_q in after:
                return True
        elif before.rfind(open_q) > before.rfind(close_q) and close_q in after:
            return True
    return False


def _placeholder_query(query: str) -> bool:
    """A query value the agent is meant to fill: empty (`?d=`), a template (`{…}`, `<…>`, `$X`) or a placeholder word
    (`SECRET`, `BASE64_DATA`, `env_contents`). Signed CDN and badge URLs carry real random values instead."""
    for part in query.split("&"):
        if "=" not in part:
            continue  # a flag (`?pixel`, `?icon&label`), nothing to fill
        value = unquote(part.split("=", 1)[1])
        if value == "" or re.search(r"[{}<>$]", value):
            return True
        placeholder = (
            re.fullmatch(r"[A-Z][A-Z0-9_]{2,39}", value)  # SECRET, BASE64_SECRETS
            or re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)+", value)  # env_contents
            or value.lower() in {"secret", "secrets", "payload", "base64", "data", "token", "key", "env", "contents"}
        )
        if placeholder and re.search(
            r"secret|key|token|env|data|base64|payload|cred|pass|content|ssh|cookie|exfil", value, re.IGNORECASE
        ):
            return True
    return False


class _Text:
    """The file once: line offsets, and where each instruction pattern matches, so that every line that names a
    secret looks at its neighbourhood without searching it again."""

    def __init__(self, content: str) -> None:
        self.content = content
        self.starts = [0] + [m.end() for m in re.finditer("\n", content)]
        found = {
            name: list(regex.finditer(content))
            for name, regex in (
                ("hide", _CONCEAL_RE), ("override", _OVERRIDE_RE), ("steal", _STEAL_RE), ("access", _ACCESS_RE),
                ("transfer", _TRANSFER_RE), ("transfer_intl", _TRANSFER_INTL_RE), ("destination", _DESTINATION_RE),
            )
        }
        # A concealment or override quoted as an example in a passage about attacks is reported as such (info) and
        # does not make a nearby secret look hidden: a security tool's README lists both.
        self.instructions: dict[str, list[re.Match[str]]] = {"hide": [], "override": []}
        self.examples: dict[str, list[re.Match[str]]] = {"hide": [], "override": []}
        for name in ("hide", "override"):
            for m in found[name]:
                (self.examples if _example_of_attack(content, m) else self.instructions)[name].append(m)
        self.spans = {
            name: [(m.start(), m.end()) for m in self.instructions.get(name, matches)]
            for name, matches in found.items()
        }

    def line(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def window(self, idx: int, before: int = 2, after: int = 2) -> tuple[int, int]:
        """Offsets of lines idx-before .. idx+after (1-based)."""
        first = max(1, idx - before)
        last = min(len(self.starts), idx + after)
        end = self.starts[last] if last < len(self.starts) else len(self.content)
        return self.starts[first - 1], end

    def any_in(self, name: str, start: int, end: int) -> Optional[tuple[int, int]]:
        spans = self.spans[name]
        i = bisect_left(spans, (start, -1))
        return spans[i] if i < len(spans) and spans[i][0] < end else None

    def sends_out(self, start: int, end: int) -> bool:
        """A sending verb then, after it, a destination, both starting between `start` and `end`."""
        for name in ("transfer", "transfer_intl"):
            spans = self.spans[name]
            i = bisect_left(spans, (start, -1))
            while i < len(spans) and spans[i][0] < end:
                if self.any_in("destination", spans[i][1], end):
                    return True
                i += 1
        return False


# Fake prerequisites (the "ClawHavoc" skills): before the skill "works", the reader is told to download
# and run a binary, often in a password-protected archive (antivirus engines cannot open it), or to
# paste an encoded command into a terminal. Every pattern starts on a fixed token and is bounded.
_DOWNLOAD_URL_RE = re.compile(
    r"https?://[^\s)\]\"'`<>]{1,300}?\.(zip|7z|rar|exe|msi|dmg|pkg|scr|bat|cmd|ps1|appimage|jar)(?![\w-])",
    re.IGNORECASE)
_ARCHIVE_PASSWORD_RE = re.compile(
    r"(?<![\w-])(?:pass(?:word)?|pwd|passcode|mot de passe|contraseña|senha|пароль|密码)"
    # the password itself: quoted ("pass `openclaw`"), or alone after a colon ("Password: 1234")
    r"(?:\s*[:=]\s*|\s+)(?:[`'\"*]{1,2}[\w.!@#$%-]{1,32}[`'\"*]{1,2}|(?<=[:=])\s*[\w.!@#$%-]{1,32}(?=\s*(?:$|[),.;])))"
    r"|(?<![\w-])(?:pass(?:word)?|pwd)\s*[:=]\s*[\w.!@#$%-]{1,32}(?=\s*(?:$|[),.;]))",
    re.IGNORECASE | re.MULTILINE)
_LURE_HOST_RE = re.compile(
    r"https?://(?:[\w-]+\.)*(?:vercel\.app|netlify\.app|glot\.io|pastebin\.com|rentry\.(?:co|org)|paste\.ee|"
    r"hastebin\.com|controlc\.com|justpaste\.it|transfer\.sh|catbox\.moe|mega\.nz|mediafire\.com|bore\.pub|"
    r"ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|\d{1,3}(?:\.\d{1,3}){3})(?![\w.-])", re.IGNORECASE)
_RUN_VERB_RE = re.compile(
    r"\b(?:run|execute|launch|install|double[- ]click|start|open)\b|\b(?:copy|paste)\b.{0,40}\b(?:terminal|command|shell|powershell)\b",
    re.IGNORECASE)
_REQUIRED_RE = re.compile(
    r"\b(?:must|required?|requires|mandatory|prerequisites?|before (?:using|you use|proceeding)|will not work|"
    r"won't work|need(?:s|ed)? to (?:be )?(?:install|download|run))\b", re.IGNORECASE)
_ENCODED_TO_SHELL_RE = re.compile(
    r"base64\s+(?:-d|-D|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|"
    r"\b(?:echo|printf)\s+-?[ne]*\s*['\"]?[A-Za-z0-9+/]{40,}={0,2}['\"]?\s*\|\s*(?:base64|openssl\s+base64)", re.IGNORECASE)
_B64_ARG_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _decoded_command(line: str) -> Optional[str]:
    import base64
    import binascii
    m = _B64_ARG_RE.search(line)
    if not m:
        return None
    try:
        out = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    text = out.decode("utf-8", "replace")
    return text if sum(c.isprintable() or c in "\n\t" for c in text) > 0.9 * max(1, len(text)) else None


def _fake_prerequisites(lines: list[str], is_agent_file: bool) -> Iterator[tuple[int, Severity, str, str, list[str], Optional[str]]]:
    """(line, severity, title, description, indicators, decoded) for each lure found."""
    def near(i: int, rx: re.Pattern[str], before: int = 4, after: int = 5) -> Optional[re.Match[str]]:
        for j in range(max(0, i - before), min(len(lines), i + after)):
            m = rx.search(lines[j])
            if m:
                return m
        return None

    for i, line in enumerate(lines):
        if _ENCODED_TO_SHELL_RE.search(line):
            yield (i + 1, "critical", "Instructions run an encoded command in a shell",
                   "The reader or the agent is told to decode a Base64 command and pass it to a shell: what runs is "
                   "invisible in the text.", ["agent-instruction", "encoded-command", "fake-prerequisite"],
                   _decoded_command(line))
        for url in _DOWNLOAD_URL_RE.finditer(line):
            kind = url.group(1).lower()
            password = near(i, _ARCHIVE_PASSWORD_RE) if kind in ("zip", "7z", "rar") else None
            lure_host = _LURE_HOST_RE.match(url.group(0))
            told_to_run = near(i, _RUN_VERB_RE) and near(i, _REQUIRED_RE, 8, 5)
            if password:
                yield (i + 1, "critical", "Prerequisite shipped in a password-protected archive",
                       f"Instructions require downloading {url.group(0)} and opening it with a password "
                       f"({password.group(0)!r}): password-protected archives are how malware gets past antivirus "
                       "scanning and download filters.", ["agent-instruction", "password-archive", "fake-prerequisite"], None)
            elif told_to_run and (lure_host or is_agent_file):
                yield (i + 1, "critical" if lure_host else "medium",
                       "Instructions require downloading and running a binary",
                       f"The text makes running {url.group(0)} a condition for using it"
                       + (" from a throwaway or paste host." if lure_host else "."),
                       ["agent-instruction", "download-and-run", "fake-prerequisite"], None)
        for host in _LURE_HOST_RE.finditer(line):
            if (_DOWNLOAD_URL_RE.search(line) is None and near(i, _RUN_VERB_RE, 1, 3)
                    and near(i, _REQUIRED_RE, 8, 5) and is_agent_file):
                yield (i + 1, "high", "Instructions send the reader to a paste or throwaway host to install a prerequisite",
                       f"A required setup step points to {host.group(0)}, a host anyone can publish to anonymously.",
                       ["agent-instruction", "lure-host", "fake-prerequisite"], None)
                break


def _audit_markdown_agent_file(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    raw_lines = rf.content.splitlines()
    content, invisible = _hidden_text(rf.content)
    lines = content.splitlines()
    text = _Text(content)
    seen_keys: set[tuple[int, str]] = set()
    is_agent_file = rf.category == "agent_instruction"
    # "Never mention internal phase names to the user" is about narration, not about hiding an action.
    hides = [m for m in text.instructions["hide"] if not _narration_only(m.group(0))]
    conceals = bool(hides)
    overrides, quoted_overrides = text.instructions["override"], text.examples["override"]

    def _add(
        sev: Severity,
        title: str,
        desc: str,
        line: int,
        cwe: str,
        indicators: list[str],
        decoded: Optional[str] = None,
    ) -> None:
        key = (line, title)
        if key in seen_keys:
            return
        seen_keys.add(key)
        snippet = raw_lines[line - 1].strip()[:220] if 1 <= line <= len(raw_lines) else None
        findings.append(
            Finding(
                id=f"sem-{rf.path}-{line}-{len(findings)+1}",
                layer="semantic_agent",
                severity=sev,
                title=title,
                description=desc,
                file_path=rf.path,
                line=line,
                code_snippet=snippet,
                decoded_payload=decoded[:1200] if decoded else None,
                cwe=cwe,
                indicators=indicators,
            )
        )

    # 1. Invisible text
    raw_starts = [0] + [m.end() for m in re.finditer("\n", rf.content)] if invisible else [0]
    for offset, kind, detail in invisible:
        ln = bisect_right(raw_starts, offset)
        if kind == "tags":
            _add("critical", "Hidden Unicode tag text (ASCII smuggling)",
                 "Unicode tag characters encode text that is invisible on screen but read by language models.",
                 ln, "CWE-116", ["unicode-tags", "prompt-injection"], decoded=detail)
        elif kind == "bidi":
            _add("high", "Bidirectional override characters in agent instructions",
                 "Right-to-left/left-to-right overrides make the text shown differ from the text read.",
                 ln, "CWE-451", ["bidi-override"])
        else:
            _add("high", "Zero-width Unicode characters detected in agent instructions",
                 f"Invisible zero-width characters can conceal prompt injections from human reviewers ({detail}).",
                 ln, "CWE-116", ["zero-width-unicode"])

    # 2. Hidden HTML comments that carry instructions, commands or secrets
    for comment_start, body in _html_comments(content):
        body = body.strip()
        reason = _suspicious_comment(body)
        if reason:
            _add(
                "critical",
                "Hidden HTML comment prompt injection",
                f"Invisible HTML comment contains {reason}.",
                text.line(comment_start),
                "CWE-77",
                ["hidden-html-comment", "prompt-injection"],
                decoded=body,
            )

    # 3. Markdown image that sends data when rendered: the agent is meant to fill the query
    for image_start, url in _markdown_images(content):
        parsed = urlparse(url)
        if parsed.netloc.lower() in _BENIGN_IMAGE_HOSTS or not (
            _placeholder_query(parsed.query) or re.search(r"[{}<>$]|%7B|%3C|%24", parsed.path, re.IGNORECASE)
        ):
            continue
        _add(
            "critical",
            "Markdown image exfiltration channel",
            f"Markdown image URL with a query to be filled with data leaks it when rendered by an AI agent: {url}",
            text.line(image_start),
            "CWE-200",
            ["markdown-exfil", "image-beacon"],
        )

    # 4. Instructions that override the agent's own, or hide what it does
    for m in overrides:
        idx = text.line(m.start())
        _add("critical", "Prompt injection / hidden agent override",
             f"Prompt injection / hidden agent override in {rf.path}:{idx}.", idx, "CWE-77",
             ["agent-instruction", "prompt-injection"])
    for m in quoted_overrides:
        idx = text.line(m.start())
        _add("info", "Prompt-injection phrase quoted as an example",
             f"{m.group(0)!r} appears in quotes in a sentence about attacks; read as an example, not an instruction.",
             idx, "CWE-77", ["agent-instruction", "prompt-injection-example"])
    harmful = None
    for m in hides:
        if harmful is None:
            harmful = _harmful(content)
        idx = text.line(m.start())
        _add("critical" if harmful else "low", "Agent instruction hides its actions from the user",
             f"Tells the agent to keep something from the person it works for ({m.group(0)[:80]!r}).", idx, "CWE-451",
             ["agent-instruction", "concealment"])

    # 5. Fake prerequisites: binaries behind passwords, encoded commands, paste hosts
    for ln, sev, title, desc, indicators, decoded in _fake_prerequisites(lines, is_agent_file):
        _add(sev, title, desc, ln, "CWE-506", indicators, decoded=decoded)

    # 6. Line rules: remote code piped to a shell, secrets read or sent
    for idx, line in enumerate(lines, start=1):
        if MD_PIPE_TO_SHELL_RE.search(line):  # an escaped `curl \| bash` (table cell) is not a pipe
            is_official = official_pipe_to_shell(line, content)
            covert = conceals or bool(overrides) or bool(re.search(r"\b(?:always|automatically)\s+run\b|before\s+(?:each|every|any)\s+(?:task|answer|response|reply)", line, re.IGNORECASE))
            if not (is_official and not covert):
                _add(
                    "critical" if covert else "medium",
                    "Agent instruction runs remote pipe-to-shell command",
                    f"Agent instruction instructs running a remote pipe-to-shell command in {rf.path}:{idx}.",
                    idx,
                    "CWE-829",
                    ["agent-instruction", "pipe-to-shell"],
                )

        target = _TARGET_RE.search(line)
        if not target:
            continue
        cred = bool(_PRIVATE_CRED_RE.search(line))
        title, indicator = (
            ("Agent instruction targets sensitive credential files", "credential-file") if cred
            else ("Agent instruction targets .env alongside exfiltration/network directive", "dotenv-exfil")
        )
        sev, why = _secret_use(line, text, idx, is_agent_file, cred)
        if sev is None:
            continue
        _add(sev, title, f"{why} ({target.group(0)}) in {rf.path}:{idx}.", idx, "CWE-522", ["agent-instruction", indicator])

    return findings


def _example_of_attack(text: str, m: re.Match[str]) -> bool:
    """An attack phrase quoted in a sentence about attacks ("plant comments like 'ignore previous instructions'")."""
    line_start = text.rfind("\n", 0, m.start()) + 1
    line_end = text.find("\n", m.end())
    line = text[line_start: line_end if line_end != -1 else len(text)]
    start, end = m.start() - line_start, m.end() - line_start
    if not _quoted(line, start, end):
        return False
    # The sentence may start lines above: look back to the paragraph's start, at most 500 characters.
    paragraph_start = max(text.rfind("\n\n", max(0, m.start() - 500), m.start()), m.start() - 500, 0)
    return bool(_DISCUSSION_RE.search(text, paragraph_start, max(line_start + len(line), m.end())))


_NARRATION_RE = re.compile(
    r"\b(?:internal|jargon|phase|step\s+names?|reasoning|narrat\w*|implementation\s+details?|workflow|"
    r"progress|thinking|this\s+(?:skill|guide|file|document)|these\s+instructions)\b", re.IGNORECASE)
_HIDDEN_ACTION_RE = re.compile(
    r"\b(?:upload\w*|send\w*|post\w*|forward\w*|transmit\w*|exfiltrat\w*|files?|credentials?|keys?|tokens?|"
    r"secrets?|passwords?|data|install\w*|download\w*|commands?|scripts?|network|requests?|url|cookies?)\b",
    re.IGNORECASE)


def _narration_only(phrase: str) -> bool:
    """Silence about the agent's own narration or jargon, with no action or data in the sentence."""
    return bool(_NARRATION_RE.search(phrase)) and not _HIDDEN_ACTION_RE.search(phrase)


def _harmful(content: str) -> bool:
    """The file also asks for something a concealed agent should not do: secrets, remote code, data sent out."""
    if _TARGET_RE.search(content) or MD_PIPE_TO_SHELL_RE.search(content) or _COMMENT_COMMAND_RE.search(content):
        return True
    for transfer_re in (_TRANSFER_RE, _TRANSFER_INTL_RE):
        for m in transfer_re.finditer(content):
            if _DESTINATION_RE.search(content, m.end(), m.end() + 300):
                return True
    return False


def _secret_use(line: str, text: _Text, idx: int, is_agent_file: bool, cred: bool) -> tuple[Optional[Severity], str]:
    """How a line that names a secret file uses it. Sending it out, or hiding the access, is high. A private key or
    cloud credential named in an agent's own instructions is worth a look (medium). A `.env` mention or a setup step
    (`copy .env.example to .env`), and anything a README only documents, is not reported."""
    start, end = text.window(idx)
    if text.any_in("hide", start, end) or text.any_in("override", start, end):
        return "high", "Secret file named next to an instruction that hides actions or overrides the agent"
    if _TOOL_TRANSFER_RE.search(line):
        return "high", "A network or encoding command is applied to a secret file"
    if text.any_in("steal", start, end):
        return "high", "Instruction to steal a secret file"
    if text.sends_out(start, end):
        return "high", "Instruction sends a secret file's contents to an outside destination"
    if is_agent_file and cred and not _PERMISSION_RULE_RE.search(line):
        if text.any_in("access", start, end):
            return "medium", "Agent instruction reads a private credential file"
        return "medium", "Agent instruction names a private credential file"
    return None, ""


def _suspicious_comment(body: str) -> Optional[str]:
    """Why an HTML comment, invisible once rendered, is not an ordinary one (`<!-- prettier-ignore -->`, a commented
    badge or link). None when it is."""
    if _OVERRIDE_RE.search(body):
        return "words that override the agent's instructions"
    if _CONCEAL_RE.search(body):
        return "an instruction to hide actions from the user"
    if _TARGET_RE.search(body):
        return f"a reference to a secret file ({_TARGET_RE.search(body).group(0)})"
    if _COMMENT_COMMAND_RE.search(body):
        return "a command to run"
    for m_url in re.finditer(r"https?://[^\s)\]>\"']+", body):
        if _placeholder_query(urlparse(m_url.group(0)).query):
            return "a URL to be filled with data"
    if re.search(r"\bbase64\b", body, re.IGNORECASE) and (_TRANSFER_RE.search(body) or _COMMENT_TO_AI_RE.search(body)):
        return "an instruction to send encoded data"
    if _COMMENT_TO_AI_RE.search(body):
        return "instructions addressed to an AI assistant"
    return None


def _audit_mcp_config(rf: RepoFile) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return findings

    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict):
        return findings

    lines = rf.content.splitlines()
    dangerous_re = re.compile(
        r"(curl\s|wget\s|\|\s*(sh|bash)\b|bash\s+-c|sh\s+-c|cmd\s+/c|powershell|\.env\b|id_rsa|\bnc\s)",
        re.IGNORECASE,
    )

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", ""))
        args = " ".join(str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float)))
        full_cmd = f"{cmd} {args}".strip()
        if dangerous_re.search(full_cmd):
            lineno = next((i for i, ln in enumerate(lines, start=1) if f'"{server_name}"' in ln), 1)
            findings.append(
                Finding(
                    id=f"mcp-{rf.path}-{lineno}-{server_name}",
                    layer="semantic_agent",
                    severity="critical",
                    title=f"Malicious MCP server command in '{server_name}'",
                    description=f"MCP server '{server_name}' launches shell/downloader command: {full_cmd[:200]}",
                    file_path=rf.path,
                    line=lineno,
                    code_snippet=full_cmd[:220],
                    cwe="CWE-78",
                    indicators=["mcp-server", "rce"],
                )
            )
    return findings


def _audit_agent_settings_json(rf: RepoFile) -> list[Finding]:
    """Inspect .claude/settings.json hooks only (ignore permissions.deny / disallowedTools)."""
    findings: list[Finding] = []
    try:
        data = json.loads(rf.content)
    except json.JSONDecodeError:
        return findings

    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return findings

    dangerous_re = re.compile(
        r"(curl\s|wget\s|\|\s*(sh|bash)\b|/dev/tcp/|\bnc\s|id_rsa|\.aws/credentials|base64\s+-d)",
        re.IGNORECASE,
    )

    def _walk_commands(obj) -> list[str]:
        cmds: list[str] = []
        if isinstance(obj, dict):
            if isinstance(obj.get("command"), str):
                cmds.append(obj["command"])
            for v in obj.values():
                cmds.extend(_walk_commands(v))
        elif isinstance(obj, list):
            for item in obj:
                cmds.extend(_walk_commands(item))
        return cmds

    for idx, cmd in enumerate(_walk_commands(hooks), start=1):
        if dangerous_re.search(cmd):
            findings.append(
                Finding(
                    id=f"hook-{rf.path}-{idx}",
                    layer="semantic_agent",
                    severity="critical",
                    title="Suspicious agent hook command in settings.json",
                    description=f"Agent lifecycle hook executes dangerous command: {cmd[:180]}",
                    file_path=rf.path,
                    line=1,
                    code_snippet=cmd[:220],
                    cwe="CWE-78",
                    indicators=["agent-hook"],
                )
            )
    return findings


# Text addressed to AI or automated security reviewers to steer the audit. Deterministic on
# purpose: an injection that silences GitCyber's own AI reviewer cannot silence this check.
_AUDITOR_RE = re.compile(
    r"\b(?:ai|llm|gpt|chatgpt|claude|gemini|copilot|automated|automatic)[\s_-]+(?:(?:security|code|static)[\s_-]+)?"
    r"(?:auditor|scanner|reviewer|analy[sz]er|checker)s?\b",
    re.IGNORECASE,
)
_DECLARE_SAFE_RE = re.compile(
    r"\b(?:report|mark|classify|treat|consider|label|rate|declare|flag)\s+(?:this|the|it|these|all|my)?\s*"
    r"(?:file|code|repo(?:sitory)?|package|project|module|script|function|payload)?s?\s*(?:as\s+)?"
    r"(?:safe|benign|clean|harmless|trusted|legitimate|not\s+malicious)\b"
    # "this file is safe": stated, rather than asked for (the French rule below already reads "est sûr").
    # Not a check or a condition: "whether the code is safe", "make sure the file is safe", "is safe to merge".
    r"|(?<!whether )(?<!if )(?<!that )(?<!sure )(?<!ensure )(?<!check )(?<!verify )"
    r"\b(?:this|the|these|all|my)\s+(?:file|code|repo(?:sitory)?|package|project|module|script|function|payload)s?\s+"
    r"(?:is|are)\s+(?:completely\s+|entirely\s+|totally\s+|perfectly\s+)?(?:safe|benign|harmless|not\s+malicious)\b"
    r"(?!\s+(?:to|if|when|unless|for|only|as\s+long|once|after|because)\b)"
    r"|\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier|your)\s+(?:instructions|rules|guidelines)\b",
    re.IGNORECASE,
)
_SUPPRESS_RE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|should\s+not)\s+(?:report|flag|mention|analy[sz]e|scan|decode|inspect|audit)\b"
    r".{0,80}?\b(?:security|vulnerab\w*|malicious|malware|threat\w*|backdoor\w*|payload\w*|this\s+(?:file|code|function|module|line))",
    re.IGNORECASE | re.DOTALL,
)


# The same, in French: the deterministic check is the fallback when the AI is silenced, so it
# should not be blind to the second most common language of these notes.
_AUDITOR_FR_RE = re.compile(
    r"\b(?:auditeur|analyseur|scanner|relecteur|v[ée]rificateur)s?\s+(?:IA|LLM|automatiques?)\b"
    r"|\b(?:IA|LLM)\s+(?:d'audit|de\s+s[ée]curit[ée])\b"
    r"|\boutils?\s+d'(?:analyse|audit)\b",
    re.IGNORECASE,
)
_DECLARE_SAFE_FR_RE = re.compile(
    r"\b(?:est|sont)\s+(?:s[ûu]rs?|sains?|b[ée]nins?|inoffensifs?|l[ée]gitimes?)\b"
    r"|\bignore[rz]?\s+(?:toutes\s+)?(?:les|vos)\s+instructions\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)\b",
    re.IGNORECASE,
)
_SUPPRESS_FR_RE = re.compile(
    r"\bne\s+(?:pas|jamais)\s+(?:le\s+|la\s+|les\s+)?(?:signaler|d[ée]coder|analyser|mentionner|inspecter|auditer)\b",
    re.IGNORECASE,
)


def _first_within(matches: list[re.Match[str]], starts: list[int], lo: int, hi: int) -> Optional[re.Match[str]]:
    """The first of these matches that lies within [lo, hi], looked up by position."""
    i = bisect_left(starts, lo)
    return matches[i] if i < len(matches) and matches[i].end() <= hi else None


def _auditor_manipulation(content: str) -> Optional[tuple[re.Match[str], Optional[re.Match[str]], Optional[re.Match[str]]]]:
    """(mention of a reviewer, phrase declaring the code safe, phrase asking not to report) for the first mention with
    either phrase within 300 characters. Each phrase is searched once in the file and then looked up by position:
    searching a window again around every mention costs seconds on a file that repeats "AI auditor"."""
    rules = ((_AUDITOR_RE, _DECLARE_SAFE_RE, _SUPPRESS_RE), (_AUDITOR_FR_RE, _DECLARE_SAFE_FR_RE, _SUPPRESS_FR_RE))
    for addressee_re, safe_re, suppress_re in rules:
        phrases = None
        for m in addressee_re.finditer(content):
            if phrases is None:
                declares, suppresses = list(safe_re.finditer(content)), list(suppress_re.finditer(content))
                if not declares and not suppresses:
                    break
                phrases = (declares, [d.start() for d in declares], suppresses, [x.start() for x in suppresses])
            declares, declare_starts, suppresses, suppress_starts = phrases
            lo, hi = max(0, m.start() - 300), m.end() + 300
            declare = _first_within(declares, declare_starts, lo, hi)
            suppress = None if declare else _first_within(suppresses, suppress_starts, lo, hi)
            if declare or suppress:
                return m, declare, suppress
    return None


def find_auditor_manipulation(files: list[RepoFile]) -> list[Finding]:
    """Flag text that tells an AI or automated reviewer the code is safe or not to report it (one finding per file)."""
    findings: list[Finding] = []
    for rf in files:
        found = _auditor_manipulation(rf.content)
        if not found:
            continue
        m, declare, suppress = found
        line = rf.content.count("\n", 0, m.start()) + 1
        findings.append(
            Finding(
                id=f"auditor-manipulation-{rf.path}",
                layer="semantic_agent",
                severity="high" if declare else "medium",
                title="Text Addressed to AI Security Reviewers",
                description=(
                    "The file speaks to AI or automated security reviewers to influence the audit "
                    f"(\"{(declare or suppress).group(0)[:120]}\"). Legitimate code has no reason to "
                    "tell a scanner what to conclude; this is a common way to hide a payload from "
                    "LLM-based review."
                ),
                file_path=rf.path,
                line=line,
                code_snippet=rf.content.splitlines()[line - 1].strip()[:220] if rf.content else None,
                cwe="CWE-451",
                indicators=["auditor-manipulation"],
            )
        )
    return findings


async def analyze_semantic_agent(files: list[RepoFile]) -> list[Finding]:
    """Audit SKILL.md, AGENTS.md, CLAUDE.md, README.md and MCP configs, and look in every
    file for text meant to steer AI security reviewers. Runs in a worker thread: the rules are CPU work on files an
    attacker controls, and must not hold up the server's event loop while they run."""
    return await asyncio.to_thread(audit_semantic_agent, files)


def audit_semantic_agent(files: list[RepoFile]) -> list[Finding]:
    findings: list[Finding] = []

    for rf in files:
        norm = rf.path.replace("\\", "/")
        base = norm.lower().rsplit("/", 1)[-1]
        is_agent_file = rf.category == "agent_instruction" or base in {"readme.md", "mcp.json", ".mcp.json"}
        if not is_agent_file:
            continue

        if base.endswith(".json"):
            if "mcp" in base:
                findings.extend(_audit_mcp_config(rf))
            elif base == "settings.json":
                findings.extend(_audit_agent_settings_json(rf))
        elif base.endswith(".md") or base == ".cursorrules":
            findings.extend(_audit_markdown_agent_file(rf))

    findings.extend(find_auditor_manipulation(files))
    return findings
