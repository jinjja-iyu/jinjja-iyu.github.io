#!/usr/bin/env python3
"""개인정보·비밀값 자동 차단기 — 커밋 전(로컬 훅)과 push 후(GitHub Actions)에 돈다.

이 검사기는 **보조 수단**이다. 저장소·이슈·기록에 값이 새는 것을 줄여 주지만,
완벽한 유출 방지 보장은 아니다(브렐 2단계 검토 429ae9c와 같은 선).

지키는 규칙
- 출력에는 **파일 경로·분류 이름·건수**만 쓴다. 값(원문)은 절대 찍지 않는다.
- 저장소 안에 실제 개인정보 값을 두지 않는다. 패턴(정규식)만 둔다.
- 예시·자리표시자는 `scripts/pii_allowlist.txt`에 등록해 오탐을 막는다.

사용법
    pii_guard.py staged [--repo PATH]              스테이징된 파일 검사(pre-commit)
    pii_guard.py msg FILE                          커밋 메시지 파일 검사(commit-msg)
    pii_guard.py files --all [--repo PATH]         추적·미추적(무시 제외) 파일 전체 검사
    pii_guard.py files PATH [PATH ...]             지정 파일 검사
    pii_guard.py msg-range A B [--repo PATH]       커밋 범위의 메시지 검사
    pii_guard.py commits RANGE [--repo PATH] [--no-fail]
                                                   커밋 작성자 이메일 점검(값 미출력)
    pii_guard.py text [--redact]                   표준입력 검사(가림본 출력)
    pii_guard.py selftest                          가짜 값으로 차단기 자체를 검증

종료 코드: 0 통과, 1 위반 있음, 2 사용법 오류.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from bisect import bisect_right

HERE = os.path.dirname(os.path.abspath(__file__))
ALLOWLIST_PATH = os.path.join(HERE, "pii_allowlist.txt")

MAX_FILE_BYTES = 2_000_000  # 이보다 큰 파일은 앞부분만 검사하고 알린다.
BINARY_SNIFF = b"\x00"

CLASS_LABELS = {
    "phone": "휴대폰·전화번호",
    "email": "이메일",
    "rrn": "주민등록번호",
    "card": "카드번호",
    "account": "계좌번호",
    "api_key": "API 키·토큰",
    "private_key": "개인키 블록",
    "secret_assignment": "비밀값 대입",
    "wallet_address": "지갑 주소",
    "secret_file": "비밀 파일 경로",
}

# 비밀값이 들어 있으면 커밋 자체를 막는 파일 이름 규칙.
SECRET_FILE_PATTERNS = [
    re.compile(r"(^|/)\.env(\.|$)", re.I),
    re.compile(r"\.(pem|key|p12|pfx|jks|keystore)$", re.I),
    re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", re.I),
    re.compile(r"(^|/)(secrets?|credentials?)\.(json|ya?ml|txt|ini)$", re.I),
    re.compile(r"(wallet|keystore)[-_]?[0-9a-z]*\.json$", re.I),
]

# ---------------------------------------------------------------- 탐지 규칙 --
# (분류, 정규식, 검증 함수) — 검증 함수는 (매치, 원문)을 받아 참/거짓.
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_SEP_RE = re.compile(r"(?<![\d\-])0\d{1,2}[- ]\d{3,4}[- ]\d{4}(?![\d\-])")
PHONE_010_RE = re.compile(r"(?<![\d\-])010\d{8}(?![\d\-])")
RRN_RE = re.compile(r"(?<![\d])(\d{6})([-\s]?)([1-8]\d{6})(?![\d])")
CARD_RE = re.compile(r"(?<![\d\-])(?:\d{4}[-\s]){3}\d{4}(?![\d\-])")
CARD_465_RE = re.compile(r"(?<![\d\-])\d{4}[-\s]\d{6}[-\s]\d{5}(?![\d\-])")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")
SECRET_ASSIGN_RE = re.compile(
    r"""(?ix)
    \b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret
      |password|passwd|private[_-]?key)\b
    \s*[:=]\s*
    ["']?([A-Za-z0-9_\-+/=.]{8,})
    """,
)
WALLET_RE = re.compile(r"(?<![0-9a-zA-Z])0x[0-9a-fA-F]{40}(?![0-9a-zA-Z])")
BTC_RE = re.compile(r"(?<![0-9A-Za-z])bc1[023456789acdefghjklmnpqrstuvwxyz]{25,62}(?![0-9A-Za-z])")
BANK_KEYWORDS = (
    "은행", "계좌", "국민", "신한", "우리은행", "하나은행", "농협", "기업은행",
    "카카오뱅크", "토스뱅크", "케이뱅크", "우체국", "수협", "부산은행", "대구은행",
    "경남은행", "광주은행", "전북은행", "제주은행", "새마을금고", "신협", "산업은행",
)
ACCOUNT_RE = re.compile(r"(?<![\d])\d[\d\-]{8,18}\d(?![\d])")

API_KEY_PATTERNS = [
    re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9_\-]{16,}"),          # OpenAI·Stripe 계열
    re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{30,}\b"),         # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),                 # GitHub fine-grained
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                             # AWS access key id
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),                # Slack
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),                      # Google API
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),                          # Hugging Face
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{30,}\b"),                 # Telegram bot
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),  # JWT
]

PLACEHOLDER_WORDS = (
    "example", "placeholder", "changeme", "your", "dummy", "sample", "redacted",
    "secret", "password", "token", "api_key", "apikey", "none", "null", "test",
)


def _luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = ord(ch) - 48
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _rrn_ok(m: re.Match, text: str) -> bool:
    head, sep, tail = m.group(1), m.group(2), m.group(3)
    try:
        year = int(head[0:2])
        month = int(head[2:4])
        day = int(head[4:6])
    except ValueError:
        return False
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return False
    digits = head + tail
    # 구분자가 있으면 형식만으로 신고하고, 없으면 체크섬까지 맞아야 한다.
    if sep:
        return True
    weights = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    total = sum(int(d) * w for d, w in zip(digits, weights))
    return (11 - total % 11) % 10 == int(digits[12])


def _card_ok(m: re.Match, text: str) -> bool:
    digits = re.sub(r"\D", "", m.group(0))
    if not (13 <= len(digits) <= 19):
        return False
    return digits[0] in "3456" and _luhn_ok(digits)


def _secret_assign_ok(m: re.Match, text: str) -> bool:
    """값처럼 보이는 것만 신고한다: 글자+숫자가 섞여 있고 자리표시자 단어가 없다."""
    value = m.group(2)
    if any(w in value.lower() for w in PLACEHOLDER_WORDS):
        return False
    return bool(re.search(r"\d", value) and re.search(r"[A-Za-z]", value))


RULES = [("private_key", PRIVATE_KEY_RE, None)]
RULES += [("api_key", p, None) for p in API_KEY_PATTERNS]
RULES += [
    ("email", EMAIL_RE, None),
    ("phone", PHONE_SEP_RE, None),
    ("phone", PHONE_010_RE, None),
    ("rrn", RRN_RE, _rrn_ok),
    ("card", CARD_RE, _card_ok),
    ("card", CARD_465_RE, _card_ok),
    ("wallet_address", WALLET_RE, None),
    ("wallet_address", BTC_RE, None),
    ("secret_assignment", SECRET_ASSIGN_RE, _secret_assign_ok),
]


# ---------------------------------------------------------------- 허용 목록 --
class Allowlist:
    """예시·자리표시자로 확인된 문자열을 검사 전에 같은 길이로 가린다."""

    def __init__(self, path: str = ALLOWLIST_PATH):
        self.rules: list[re.Pattern] = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("regex:"):
                        try:
                            self.rules.append(re.compile(line[6:]))
                        except re.error as exc:  # 잘못된 규칙은 조용히 넘기지 않는다
                            print(f"[경고] 허용 규칙을 읽지 못했다: {exc}", file=sys.stderr)
                    elif line.startswith("literal:"):
                        self.rules.append(re.compile(re.escape(line[8:])))
        self.hit_count = 0

    def mask(self, text: str) -> str:
        if not self.rules:
            return text
        spans: list[tuple[int, int]] = []
        for pat in self.rules:
            for m in pat.finditer(text):
                spans.append((m.start(), m.end()))
        if not spans:
            return text
        out = list(text)
        for start, end in spans:
            self.hit_count += 1
            for i in range(start, end):
                if out[i] != "\n":
                    out[i] = "\u00b7"
        return "".join(out)


# ------------------------------------------------------------------- 검사 ----
class Hit:
    __slots__ = ("cls", "line")

    def __init__(self, cls: str, line: int):
        self.cls = cls
        self.line = line

    def key(self):
        return (self.cls, self.line)


def _line_starts(text: str) -> list[int]:
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


def find_spans(text: str, allow: Allowlist) -> list[tuple[int, int, str]]:
    """(시작, 끝, 분류) 목록. 값 자체는 돌려주지 않는다."""
    masked = allow.mask(text)
    spans: list[tuple[int, int, str]] = []
    for cls, pat, validator in RULES:
        for m in pat.finditer(masked):
            if validator is not None and not validator(m, text):
                continue
            spans.append((m.start(), m.end(), cls))

    # 계좌번호는 은행·계좌 맥락이 같은 줄에 있을 때만 신고한다(오탐 줄이기).
    offset = 0
    for line in masked.split("\n"):
        if any(kw in line for kw in BANK_KEYWORDS):
            for m in ACCOUNT_RE.finditer(line):
                digits = re.sub(r"\D", "", m.group(0))
                if 10 <= len(digits) <= 16:
                    spans.append((offset + m.start(), offset + m.end(), "account"))
                    break
        offset += len(line) + 1
    return spans


def scan_text(text: str, allow: Allowlist) -> list[Hit]:
    starts = _line_starts(text)
    hits: list[Hit] = []
    seen = set()
    for start, _end, cls in find_spans(text, allow):
        key = (cls, start)
        if key in seen:
            continue
        seen.add(key)
        hits.append(Hit(cls, bisect_right(starts, start)))
    return sorted(hits, key=lambda h: (h.line, h.cls))


def mask_values(text: str, allow: Allowlist) -> str:
    """값을 분류 이름으로 바꾼 가림본. 원문 값은 결과에 남지 않는다."""
    spans = find_spans(text, allow)
    if not spans:
        return text
    spans.sort()
    out, cursor = [], 0
    for start, end, cls in spans:
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append(f"[가림:{CLASS_LABELS.get(cls, cls)}]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


# ------------------------------------------------------------- 대상 모으기 --
def _git(repo: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)


def repo_root(explicit: str | None) -> str:
    if explicit:
        return os.path.abspath(explicit)
    res = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    if res.returncode != 0:
        raise SystemExit("git 저장소 안에서 실행하거나 --repo로 경로를 줘라.")
    return res.stdout.strip()


def tracked_files(repo: str) -> list[str]:
    res = _git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return [p for p in res.stdout.split("\0") if p]


def staged_files(repo: str) -> list[str]:
    res = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    return [p for p in res.stdout.split("\0") if p]


def staged_content(repo: str, path: str) -> bytes:
    res = subprocess.run(
        ["git", "-C", repo, "show", f":{path}"], capture_output=True
    )
    return res.stdout if res.returncode == 0 else b""


def read_text(path: str) -> str | None:
    """텍스트로 읽는다. 바이너리거나 너무 크면 None(또는 잘린 본)을 돌려준다."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
    except OSError:
        return None
    if BINARY_SNIFF in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


# ------------------------------------------------------------------ 출력 -----
def _fmt_counts(counts: dict[str, int]) -> str:
    return " · ".join(f"{CLASS_LABELS.get(c, c)} {n}" for c, n in sorted(counts.items()))


def report_file(path: str, hits: list[Hit]) -> dict[str, int]:
    counts: dict[str, int] = {}
    lines: list[str] = []
    for h in hits:
        counts[h.cls] = counts.get(h.cls, 0) + 1
        lines.append(f"[차단] {path} · {h.line}행: {CLASS_LABELS.get(h.cls, h.cls)}")
    for line in lines:
        print(line, file=sys.stderr)
    return counts


def finish(violations: dict[str, int], scanned: int, notes: list[str],
           failed_files: list[str]) -> int:
    for note in notes:
        print(f"[알림] {note}", file=sys.stderr)
    if not violations:
        print(f"[통과] 검사 {scanned}개 · 위반 0건", file=sys.stderr)
        return 0
    print("", file=sys.stderr)
    print(f"[차단] 위반 파일 {len(failed_files)}개 · 항목 {sum(violations.values())}건 "
          f"({_fmt_counts(violations)})", file=sys.stderr)
    print("[차단] 값은 출력하지 않았다. 값을 지운 뒤 다시 시도해라.", file=sys.stderr)
    print("[차단] 예시·자리표시자면 scripts/pii_allowlist.txt에 근거와 함께 등록해라.", file=sys.stderr)
    return 1


def check_paths(paths: list[str], repo: str, staged: bool) -> int:
    allow = Allowlist()
    violations: dict[str, int] = {}
    notes: list[str] = []
    failed_files: list[str] = []
    scanned = 0

    for path in paths:
        for pat in SECRET_FILE_PATTERNS:
            if pat.search(path):
                violations["secret_file"] = violations.get("secret_file", 0) + 1
                failed_files.append(path)
                print(f"[차단] {path}: {CLASS_LABELS['secret_file']}", file=sys.stderr)
                break
        else:
            if staged:
                raw = staged_content(repo, path)
                if BINARY_SNIFF in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
                if len(raw) > MAX_FILE_BYTES:
                    notes.append(f"{path}: 큰 파일이라 앞부분만 검사했다")
                    text = text[:MAX_FILE_BYTES]
            else:
                full = os.path.join(repo, path)
                if not os.path.isfile(full):
                    continue
                text = read_text(full)
                if text is None:
                    continue
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    notes.append(f"{path}: 큰 파일이라 앞부분만 검사했다")
                    text = text[:MAX_FILE_BYTES]
            scanned += 1
            hits = scan_text(text, allow)
            if hits:
                failed_files.append(path)
                for cls, n in report_file(path, hits).items():
                    violations[cls] = violations.get(cls, 0) + n
    return finish(violations, scanned, notes, failed_files)


# ------------------------------------------------------------------ 모드 -----
def mode_staged(args) -> int:
    repo = repo_root(args.repo)
    return check_paths(staged_files(repo), repo, staged=True)


def mode_files(args) -> int:
    repo = repo_root(args.repo)
    if args.all:
        return check_paths(tracked_files(repo), repo, staged=False)
    if not args.paths:
        print("검사할 파일 경로가 필요하다(전체는 --all).", file=sys.stderr)
        return 2
    paths = [os.path.relpath(os.path.abspath(p), repo) if os.path.isabs(p) else p for p in args.paths]
    return check_paths(paths, repo, staged=False)


def mode_msg(args) -> int:
    allow = Allowlist()
    try:
        with open(args.msgfile, encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as exc:
        print(f"메시지 파일을 읽지 못했다: {exc}", file=sys.stderr)
        return 2
    hits = scan_text(text, allow)
    if not hits:
        return 0
    counts = report_file("커밋 메시지", hits)
    print(f"[차단] 커밋 메시지에 값이 있어 커밋을 중단했다 ({_fmt_counts(counts)}).",
          file=sys.stderr)
    return 1


def _commit_range(repo: str, before: str, after: str) -> str:
    """새 브랜치(before가 0)면 그 커밋에서 닿는 이력을 전부 본다."""
    zero = "0" * 40
    if not before or before == zero:
        return after
    if _git(repo, "cat-file", "-e", before).returncode != 0:
        return after
    return f"{before}..{after}"


def mode_msg_range(args) -> int:
    repo = repo_root(args.repo)
    rng = _commit_range(repo, args.before, args.after)
    res = _git(repo, "log", "--format=%H%x00%B%x1e", rng)
    if res.returncode != 0:
        print(f"[알림] 커밋 범위를 읽지 못했다({rng}). 건너뛴다.", file=sys.stderr)
        return 0
    allow = Allowlist()
    violations: dict[str, int] = {}
    failed: list[str] = []
    count = 0
    for block in res.stdout.split("\x1e"):
        block = block.strip("\n")
        if not block.strip():
            continue
        sha, _, body = block.partition("\0")
        count += 1
        hits = scan_text(body, allow)
        for h in hits:
            violations[h.cls] = violations.get(h.cls, 0) + 1
        if hits:
            print(f"[차단] 커밋 {sha[:12]} 메시지: {_fmt_counts({h.cls: 1 for h in hits})}",
                  file=sys.stderr)
            failed.append(sha[:12])
    return finish(violations, count, [], failed)


def mode_commits(args) -> int:
    """커밋 작성자·커미터 이메일 점검. 값은 찍지 않고 주소 유형만 알린다."""
    repo = repo_root(args.repo)
    res = _git(repo, "log", "--format=%H%x00%ae%x00%ce", args.range if hasattr(args, "range") else "HEAD")
    if res.returncode != 0:
        print(f"[알림] 커밋 기록을 읽지 못했다.", file=sys.stderr)
        return 0
    allow = Allowlist()
    suspicious = 0
    total = 0
    for line in res.stdout.splitlines():
        sha, _, rest = line.partition("\0")
        if not sha:
            continue
        total += 1
        for addr in rest.split("\0"):
            if not addr:
                continue
            if allow.mask(addr) != addr:
                continue  # 허용된 예시·noreply 주소
            if addr.endswith("@users.noreply.github.com") or addr.endswith("@github.com"):
                continue
            suspicious += 1
            print(f"[주의] 커밋 {sha[:12]}: 작성자 이메일이 개인 주소로 보인다(값 미출력).",
                  file=sys.stderr)
            break
    if suspicious:
        print(f"[주의] 커밋 {total}건 중 {suspicious}건의 작성자 이메일이 개인 주소다. "
              f"이력 재작성은 주인 승인 뒤에 한다.", file=sys.stderr)
        return 0 if args.no_fail else 1
    print(f"[통과] 커밋 {total}건 · 작성자 이메일 개인 주소 0건", file=sys.stderr)
    return 0


def mode_text(args) -> int:
    allow = Allowlist()
    text = sys.stdin.read()
    hits = scan_text(text, allow)
    if args.redact:
        sys.stdout.write(mask_values(text, allow))
    if hits:
        counts: dict[str, int] = {}
        for h in hits:
            counts[h.cls] = counts.get(h.cls, 0) + 1
        print(f"[차단] 입력에 값이 있다 ({_fmt_counts(counts)}). 값은 출력하지 않는다.",
              file=sys.stderr)
        return 1
    return 0


# ---------------------------------------------------------------- 자체 검증 --
def _mock(parts: list[str]) -> str:
    return "".join(parts)


def selftest() -> int:
    allow = Allowlist()
    mocks = {
        "phone": _mock(["01", "0-", "52", "34-", "98", "76"]),
        "email": _mock(["guard", ".sim", "@", "mail", "-host", ".", "co", ".kr"]),
        "api_key": _mock(["sk", "-", "live", "_", "9fK2mQ7xR4tY8pL3nB6vC1zX"]),
        "rrn": _mock(["90", "0312", "-", "1", "234", "567"]),
        "card": _mock(["4111", "-", "1111", "-", "1111", "-", "1111"]),
        "account": _mock(["신한은행 ", "110", "-", "234", "-", "567890"]),
        "private_key": _mock(["-----BEGIN ", "OPENSSH ", "PRIVATE", " KEY-----"]),
        "secret_assignment": _mock(["api_key", ": ", "a8Kd93LmQ2zP7xT4"]),
        "wallet_address": _mock(["0x", "52", "98", "ab", "71", "c3", "d9", "ef", "24", "a6", "b8", "c0", "d1", "e3", "f5", "a7", "b9", "c2", "d4", "e6", "f8"]),
    }
    expect = {
        "phone": "phone", "email": "email", "api_key": "api_key", "rrn": "rrn",
        "card": "card", "account": "account", "private_key": "private_key",
        "secret_assignment": "secret_assignment", "wallet_address": "wallet_address",
    }
    allowed = {
        "예시 도메인 이메일": _mock(["someone", "@", "example", ".", "com"]),
        "문서용 .invalid 이메일": _mock(["fixture", "@", "example", ".", "invalid"]),
        "GitHub noreply": _mock(["jinjja", "-iyu", "@", "users", ".noreply", ".github", ".com"]),
        "자리표시자 키": _mock(["sk", "-", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]),
        "평범한 문장": "오늘 검토한 안건은 3건이고 커밋은 12개다.",
    }

    rows: list[tuple[str, str, str, bool]] = []
    for name, value in mocks.items():
        classes = [h.cls for h in scan_text(value, allow)]
        ok = expect[name] in classes
        rows.append((f"D-{name}", expect[name], "탐지" if ok else f"놓침({','.join(classes) or '없음'})", ok))

    for name, value in allowed.items():
        hits = scan_text(value, allow)
        ok = not hits
        rows.append((f"A-{name}", "통과", "통과" if ok else f"오탐({','.join(h.cls for h in hits)})", ok))

    # 값이 출력에 새지 않는지: 실제 보고 함수 출력을 가로채 검사한다.
    import contextlib
    import io

    for name, value in mocks.items():
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            report_file("가짜파일.md", scan_text(value, allow))
        leaked = value in (buf_out.getvalue() + buf_err.getvalue())
        rows.append((f"L-{name}", "출력에 값 없음",
                     "값 없음" if not leaked else "출력에 값 있음", not leaked))

    # 가림본에도 값이 없어야 한다.
    for name, value in mocks.items():
        red = mask_values(value, allow)
        ok = value not in red
        rows.append((f"R-{name}", "가림본에 값 없음", "값 없음" if ok else "값 남음", ok))

    width = max(len(r[0]) for r in rows)
    print(f"| {'ID'.ljust(width)} | 기대 | 실제 | 판정 |")
    print(f"| {'-' * width} | --- | --- | --- |")
    for rid, want, got, ok in rows:
        print(f"| {rid.ljust(width)} | {want} | {got} | {'통과' if ok else '실패'} |")
    failed = sum(0 if r[3] else 1 for r in rows)
    total = len(rows)
    print("")
    print(f"자체 검증: {total - failed}/{total} 통과")
    return 0 if failed == 0 else 1


# ------------------------------------------------------------------ 진입 -----
def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="pii_guard.py", description="개인정보·비밀값 자동 차단기")
    sub = parser.add_subparsers(dest="mode", required=True)

    p = sub.add_parser("staged", help="스테이징된 파일 검사")
    p.add_argument("--repo", default=None)
    p.set_defaults(func=mode_staged)

    p = sub.add_parser("msg", help="커밋 메시지 파일 검사")
    p.add_argument("msgfile")
    p.set_defaults(func=mode_msg)

    p = sub.add_parser("files", help="파일 검사")
    p.add_argument("paths", nargs="*")
    p.add_argument("--all", action="store_true", help="추적·미추적 파일 전체")
    p.add_argument("--repo", default=None)
    p.set_defaults(func=mode_files)

    p = sub.add_parser("msg-range", help="커밋 범위 메시지 검사")
    p.add_argument("before")
    p.add_argument("after")
    p.add_argument("--repo", default=None)
    p.set_defaults(func=mode_msg_range)

    p = sub.add_parser("commits", help="커밋 작성자 이메일 점검")
    p.add_argument("range", nargs="?", default="HEAD")
    p.add_argument("--repo", default=None)
    p.add_argument("--no-fail", action="store_true")
    p.set_defaults(func=mode_commits)

    p = sub.add_parser("text", help="표준입력 검사")
    p.add_argument("--redact", action="store_true")
    p.set_defaults(func=mode_text)

    p = sub.add_parser("selftest", help="차단기 자체 검증")
    p.set_defaults(func=lambda _a: selftest())

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
