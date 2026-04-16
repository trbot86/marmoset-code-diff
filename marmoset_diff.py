#!/usr/bin/env python3
"""
Download and diff a student's latest Marmoset submission against canonical solution.

Designed for UW Marmoset + ADFS, but includes configurable selectors and link heuristics.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import getpass
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.parse
from typing import Iterable, List, Optional, Sequence, Tuple

import requests
from bs4 import BeautifulSoup
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright


DEFAULT_BASE_URL = "https://marmoset.student.cs.uwaterloo.ca"
ASSIGNMENT_RE = re.compile(r"^a[0-9]+$", re.IGNORECASE)
PASSWORD_AAD = b"marmoset_diff_password_v1"
DEFAULT_ENCRYPTED_PASSWORD_FILE = pathlib.Path("~/.config/marmoset_diff/password.enc").expanduser()
DEFAULT_SESSION_STATE_FILE = pathlib.Path("~/.config/marmoset_diff/playwright_state.json").expanduser()
DEFAULT_USERNAME = "t35brown@uwaterloo.ca"
SCRYPT_MAXMEM = 256 * 1024 * 1024  # 256 MiB cap to avoid OpenSSL default-limit failures


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Download student's latest submission + canonical solution and diff them."
    )
    p.add_argument("--student", help="Student name query (first, last, or both)")
    p.add_argument("--assignment", help="Assignment id (e.g. a1, a2, a10)")
    p.add_argument(
        "--username",
        default=os.environ.get("MARMOSET_USER") or DEFAULT_USERNAME,
        help="Marmoset/ADFS username",
    )
    p.add_argument("--password", default=os.environ.get("MARMOSET_PASS"), help="Marmoset/ADFS password")
    p.add_argument(
        "--prompt-password",
        action="store_true",
        help="Prompt for password securely (recommended; avoids env vars / shell args)",
    )
    p.add_argument("--course", help="Optional course filter hint (text match)")
    p.add_argument("--out-dir", default="downloads", help="Root output directory")
    p.add_argument("--no-headless", dest="headless", action="store_false", help="Run browser visibly")
    p.set_defaults(headless=True)
    p.add_argument("--timeout-ms", type=int, default=30000, help="Playwright timeout in ms")
    p.add_argument("--max-pages", type=int, default=12, help="Max pages to crawl while discovering links")
    p.add_argument("--keep-archives", action="store_true", help="Keep downloaded archive files")
    p.add_argument("--debug-dir", default="debug", help="Where to store debug html/png when flow fails")
    p.add_argument(
        "--session-state",
        default=str(DEFAULT_SESSION_STATE_FILE),
        help="Playwright storage-state file for session reuse",
    )
    p.add_argument(
        "--no-session-cache",
        action="store_true",
        help="Disable session reuse and always perform full login",
    )
    p.add_argument(
        "--init-encrypted-password",
        action="store_true",
        help="Initialize/update the hardcoded encrypted password file, then exit",
    )
    p.add_argument(
        "--config",
        help=(
            "Optional JSON config for selector overrides. Keys: "
            "assignment_link_regex, student_link_regex, solution_link_regex, download_link_regex"
        ),
    )
    return p.parse_args(argv)


def die(msg: str, code: int = 2) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


def log(msg: str) -> None:
    print(msg, flush=True)


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(txt: str) -> bytes:
    return base64.b64decode(txt.encode("ascii"))


def derive_key(passkey: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        passkey.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=32,
        maxmem=SCRYPT_MAXMEM,
    )


def init_encrypted_password_file(path: pathlib.Path) -> None:
    password = getpass.getpass("Marmoset/ADFS password to encrypt: ")
    if not password:
        die("empty password; refusing to write encrypted file")
    confirm_password = getpass.getpass("Confirm password: ")
    if password != confirm_password:
        die("password confirmation did not match")

    passkey = getpass.getpass("Short passkey to unlock encrypted password: ")
    if len(passkey) < 6:
        die("passkey must be at least 6 characters")
    confirm_passkey = getpass.getpass("Confirm passkey: ")
    if passkey != confirm_passkey:
        die("passkey confirmation did not match")

    # Balanced KDF settings for server-side CLI use.
    n = 2**14
    r = 8
    p = 1
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = derive_key(passkey, salt=salt, n=n, r=r, p=p)
    ct = AESGCM(key).encrypt(nonce, password.encode("utf-8"), PASSWORD_AAD)

    blob = {
        "v": 1,
        "kdf": "scrypt",
        "n": n,
        "r": r,
        "p": p,
        "salt_b64": b64e(salt),
        "nonce_b64": b64e(nonce),
        "ct_b64": b64e(ct),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(blob, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    log(f"Wrote encrypted password file: {path}")


def load_password_from_encrypted_file(path: pathlib.Path) -> str:
    if not path.exists():
        die(f"encrypted password file not found: {path}")
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:
        die(f"failed to read encrypted password file: {e}")

    if blob.get("v") != 1 or blob.get("kdf") != "scrypt":
        die("unsupported encrypted password file format")

    passkey = getpass.getpass("Passkey to unlock encrypted password: ")
    if not passkey:
        die("empty passkey")

    try:
        key = derive_key(
            passkey,
            salt=b64d(blob["salt_b64"]),
            n=int(blob["n"]),
            r=int(blob["r"]),
            p=int(blob["p"]),
        )
        plaintext = AESGCM(key).decrypt(
            b64d(blob["nonce_b64"]),
            b64d(blob["ct_b64"]),
            PASSWORD_AAD,
        )
    except Exception:
        die("failed to decrypt password file (wrong passkey or corrupted file)")

    password = plaintext.decode("utf-8")
    if not password:
        die("decrypted password was empty")
    return password


def write_debug_page(page, out_dir: pathlib.Path, tag: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path = out_dir / f"{tag}.html"
    png_path = out_dir / f"{tag}.png"
    try:
        html_path.write_text(page.content(), encoding="utf-8")
    except Exception:
        pass
    try:
        page.screenshot(path=str(png_path), full_page=True)
    except Exception:
        pass
    log(f"[debug] wrote {html_path}")
    log(f"[debug] wrote {png_path}")


def load_config(path: Optional[str]) -> dict:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def normalize_spaces(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def lower_text(s: str) -> str:
    return normalize_spaces(s).lower()


def joined_url(base: str, href: str) -> str:
    return urllib.parse.urljoin(base, href)


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def is_marmoset_url(url: str) -> bool:
    return "marmoset.student.cs.uwaterloo.ca" in host_of(url)


def is_sso_interstitial_url(url: str) -> bool:
    host = host_of(url)
    return ("duosecurity.com" in host) or ("adfs.uwaterloo.ca" in host)


def page_needs_login(page) -> bool:
    if is_sso_interstitial_url(page.url):
        return True
    try:
        if page.locator("input[type='password']").count() > 0:
            return True
    except Exception:
        pass
    return False


def extract_duo_code_from_page(page) -> Optional[str]:
    # Duo commonly renders code as:
    # <div class="... verification-code">167</div>
    selectors = [
        ".verification-code",
        "[class*='verification-code']",
        "[data-testid*='verification-code']",
    ]
    for sel in selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0:
                txt = normalize_spaces(loc.first.inner_text())
                m = re.search(r"\b([0-9]{2,8})\b", txt)
                if m:
                    return m.group(1)
        except Exception:
            pass

    try:
        text = normalize_spaces(page.inner_text("body"))
    except Exception:
        return None
    if not text:
        return None

    patterns = [
        r"(?i)(?:enter|type|use)\s+(?:the\s+)?code[^0-9]{0,40}([0-9]{2,8})",
        r"(?i)\bcode\b[^0-9]{0,20}([0-9](?:\s*[0-9]){1,7})",
        r"(?i)\bpasscode\b[^0-9]{0,20}([0-9](?:\s*[0-9]){3,7})",
    ]
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            return re.sub(r"\s+", "", m.group(1))
    return None


def maybe_confirm_duo_device(page) -> bool:
    selectors = [
        "button:has-text('Yes, this is my device')",
        "button:has-text('Yes this is my device')",
        "button:has-text('This is my device')",
        "button:has-text('Yes, trust browser')",
        "button:has-text('Yes')",
        "input[type='submit'][value*='Yes']",
    ]
    for sel in selectors:
        try:
            loc = page.locator(sel)
            if loc.count() > 0 and loc.first.is_visible():
                loc.first.click()
                return True
        except Exception:
            continue
    return False


def wait_for_post_auth_redirect(page, timeout_ms: int, debug_dir: Optional[pathlib.Path] = None) -> bool:
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    last_logged = 0.0
    last_duo_code = None
    last_capture = 0.0
    while time.monotonic() < deadline:
        cur = page.url
        if is_marmoset_url(cur):
            log(f"[1/7] Post-auth redirect complete: {cur}")
            return True
        now = time.monotonic()
        if now - last_logged > 5:
            if is_sso_interstitial_url(cur):
                log(f"[1/7] Waiting for SSO/MFA completion at: {cur}")
                if "duosecurity.com" in host_of(cur):
                    if maybe_confirm_duo_device(page):
                        log("[1/7] Clicked Duo device confirmation button")
                        page.wait_for_timeout(1000)
                    duo_code = extract_duo_code_from_page(page)
                    if duo_code and duo_code != last_duo_code:
                        log(f"[1/7] Duo code on page: {duo_code}")
                        last_duo_code = duo_code
                    # Save snapshots periodically for offline inspection.
                    if debug_dir is not None and (now - last_capture > 15):
                        tag = f"duo_wait_{int(now)}"
                        write_debug_page(page, debug_dir, tag)
                        last_capture = now
            else:
                log(f"[1/7] Waiting for redirect, current page: {cur}")
            last_logged = now
        try:
            page.wait_for_load_state("domcontentloaded", timeout=3000)
        except PlaywrightTimeoutError:
            pass
        page.wait_for_timeout(1000)
    return False


def same_host(url_a: str, url_b: str) -> bool:
    a = urllib.parse.urlparse(url_a)
    b = urllib.parse.urlparse(url_b)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def href_filename(url: str) -> str:
    return pathlib.PurePosixPath(urllib.parse.urlparse(url).path).name


def looks_like_archive(url: str) -> bool:
    u = url.lower()
    return any(u.endswith(ext) for ext in (".zip", ".tar", ".tar.gz", ".tgz")) or "download" in u


def ensure_empty_dir(path: pathlib.Path) -> None:
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def extract_archive(archive: pathlib.Path, dest: pathlib.Path) -> None:
    ensure_empty_dir(dest)
    suffix = archive.name.lower()
    if suffix.endswith(".zip"):
        shutil.unpack_archive(str(archive), str(dest), "zip")
        return
    if suffix.endswith(".tar") or suffix.endswith(".tar.gz") or suffix.endswith(".tgz"):
        shutil.unpack_archive(str(archive), str(dest))
        return
    # Best effort fallback
    shutil.unpack_archive(str(archive), str(dest))


def infer_archive_extension(content_type: str, content_disposition: str, first_bytes: bytes) -> str:
    cd = content_disposition or ""
    ct = (content_type or "").lower()

    m = re.search(r"filename\\*?=(?:UTF-8''|\"?)([^\";]+)", cd, flags=re.IGNORECASE)
    if m:
        name = urllib.parse.unquote(m.group(1)).strip().strip('"')
        suffixes = pathlib.Path(name).suffixes
        if suffixes:
            if len(suffixes) >= 2 and "".join(suffixes[-2:]) in (".tar.gz", ".tar.bz2", ".tar.xz"):
                return "".join(suffixes[-2:])
            return suffixes[-1]

    if "zip" in ct:
        return ".zip"
    if "x-tar" in ct or "tar" in ct:
        return ".tar"
    if "gzip" in ct or "x-gzip" in ct:
        return ".tar.gz"

    b = first_bytes or b""
    if b.startswith(b"PK\x03\x04"):
        return ".zip"
    if b.startswith(b"\x1f\x8b"):
        return ".tar.gz"
    if len(b) > 265 and b[257:262] == b"ustar":
        return ".tar"
    return ""


def list_relative_files(root: pathlib.Path) -> List[pathlib.Path]:
    out: List[pathlib.Path] = []
    for p in root.rglob("*"):
        if p.is_file():
            out.append(p.relative_to(root))
    return sorted(out)


def is_text_file(path: pathlib.Path) -> bool:
    try:
        with open(path, "rb") as f:
            sample = f.read(2048)
        if b"\x00" in sample:
            return False
        return True
    except Exception:
        return False


def read_text_lines_for_diff(path: pathlib.Path) -> List[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    # Normalize line endings so CRLF/LF differences do not appear as diffs.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # splitlines() intentionally ignores final trailing newline differences.
    return text.splitlines()


def should_diff_file(rel: pathlib.Path) -> bool:
    parts = [p.lower() for p in rel.parts]
    if "build" in parts:
        return False
    suffix = rel.suffix.lower()
    return suffix in {".h", ".cpp"}


def build_unified_diff(sol_root: pathlib.Path, stu_root: pathlib.Path) -> str:
    sol_files = {p for p in set(list_relative_files(sol_root)) if should_diff_file(p)}
    stu_files = {p for p in set(list_relative_files(stu_root)) if should_diff_file(p)}
    common_files = sorted(sol_files & stu_files)

    chunks: List[str] = []
    for rel in common_files:
        s = sol_root / rel
        t = stu_root / rel

        if is_text_file(s) and is_text_file(t):
            s_lines = read_text_lines_for_diff(s)
            t_lines = read_text_lines_for_diff(t)
            if s_lines != t_lines:
                ud = difflib.unified_diff(
                    s_lines,
                    t_lines,
                    fromfile=f"solution/{rel}",
                    tofile=f"student/{rel}",
                    n=3,
                    lineterm="",
                )
                chunks.append("\n".join(ud).rstrip())
        else:
            # Binary files: compare bytes quickly.
            if s.read_bytes() != t.read_bytes():
                chunks.append(f"Binary differs: {rel}")

    return "\n\n".join([c for c in chunks if c]) + ("\n" if chunks else "")


def fill_first(page, selectors: Sequence[str], value: str, visible_only: bool = False) -> bool:
    for sel in selectors:
        loc = page.locator(sel)
        if loc.count() > 0:
            try:
                target = loc.first
                if visible_only and not target.is_visible():
                    continue
                target.fill(value)
                return True
            except Exception:
                continue
    return False


def click_first(page, selectors: Sequence[str]) -> bool:
    for sel in selectors:
        loc = page.locator(sel)
        if loc.count() > 0:
            try:
                loc.first.click()
                return True
            except Exception:
                continue
    return False


def perform_login(
    page,
    base_url: str,
    username: str,
    password: str,
    timeout_ms: int,
    debug_dir: Optional[pathlib.Path] = None,
) -> None:
    log("[1/7] Opening Marmoset login page")
    page.goto(base_url, timeout=timeout_ms, wait_until="domcontentloaded")
    log("[1/7] Login page loaded")

    if not username or not password:
        die("missing credentials: set --username/--password or MARMOSET_USER/MARMOSET_PASS")

    user_selectors = [
        "#userNameInput",
        "input[name='UserName']",
        "input[name='username']",
        "input#username",
        "input[type='email']",
        "input[type='text']",
    ]
    pass_selectors = [
        "#passwordInput",
        "input[name='Password']",
        "input[name='password']",
        "input#password",
        "input[type='password']",
    ]
    submit_selectors = [
        "#submitButton",
        "button[type='submit']",
        "input[type='submit']",
        "button:has-text('Sign in')",
        "button:has-text('Log in')",
    ]

    # UW ADFS is often paginated: username page -> Next -> password page -> Sign in.
    next_loc = page.locator("#nextButton")
    if next_loc.count() > 0 and next_loc.first.is_visible():
        filled_user = fill_first(page, user_selectors, username, visible_only=True)
        log(f"[1/7] Username page detected; user_field={filled_user}")
        if filled_user:
            next_loc.first.click()
            log("[1/7] Clicked Next")
            try:
                page.wait_for_selector("#passwordArea", state="visible", timeout=min(timeout_ms, 15000))
            except PlaywrightTimeoutError:
                pass
        filled_pass = fill_first(page, pass_selectors, password, visible_only=True)
        log(f"[1/7] Password page detected; pass_field={filled_pass}")
        if filled_pass:
            if not click_first(page, submit_selectors):
                page.keyboard.press("Enter")
            log("[1/7] Submitted credentials")
    else:
        # Non-paginated forms.
        filled_user = fill_first(page, user_selectors, username, visible_only=True)
        filled_pass = fill_first(page, pass_selectors, password, visible_only=True)
        log(f"[1/7] Login form detected: user_field={filled_user} pass_field={filled_pass}")
        if filled_user and filled_pass:
            if not click_first(page, submit_selectors):
                page.keyboard.press("Enter")
            log("[1/7] Submitted credentials")

    try:
        page.wait_for_load_state("domcontentloaded", timeout=min(timeout_ms, 15000))
    except PlaywrightTimeoutError:
        pass
    page.wait_for_timeout(2000)

    # SSO may require a second prompt; try once more if password field still present.
    if page.locator("input[type='password']").count() > 0:
        log("[1/7] Password field still present; retrying SSO submit once")
        fill_first(page, user_selectors, username, visible_only=True)
        fill_first(page, pass_selectors, password, visible_only=True)
        if not click_first(page, submit_selectors):
            page.keyboard.press("Enter")
        try:
            page.wait_for_load_state("domcontentloaded", timeout=min(timeout_ms, 15000))
        except PlaywrightTimeoutError:
            pass
        page.wait_for_timeout(2000)

    # Give SSO/MFA redirect time to complete (e.g., Duo push approval).
    wait_for_post_auth_redirect(page, timeout_ms=max(timeout_ms, 120000), debug_dir=debug_dir)


def collect_links_from_page(page, current_url: str) -> List[Tuple[str, str]]:
    html = page.content()
    soup = BeautifulSoup(html, "html.parser")
    links: List[Tuple[str, str]] = []
    for a in soup.select("a[href]"):
        href = a.get("href", "").strip()
        if not href:
            continue
        txt = normalize_spaces(a.get_text(" ", strip=True))
        abs_url = joined_url(current_url, href)
        links.append((abs_url, txt))
    return links


def score_assignment_link(url: str, text: str, assignment: str, course: Optional[str], override_re: Optional[str]) -> int:
    u = lower_text(url)
    t = lower_text(text)
    score = 0
    if assignment.lower() in u or assignment.lower() in t:
        score += 8
    if "assignment" in u or "assignment" in t:
        score += 2
    if course and (course.lower() in u or course.lower() in t):
        score += 2
    if override_re and re.search(override_re, f"{text} {url}", flags=re.IGNORECASE):
        score += 5
    return score


def score_student_link(url: str, text: str, student_query: str, override_re: Optional[str]) -> int:
    q_tokens = [tok for tok in lower_text(student_query).split(" ") if tok]
    blob = f"{lower_text(text)} {lower_text(url)}"
    if not q_tokens:
        return 0
    hits = sum(1 for tok in q_tokens if tok in blob)
    score = hits * 4
    if len(q_tokens) > 1 and all(tok in blob for tok in q_tokens):
        score += 4
    if "student" in blob or "user" in blob:
        score += 1
    if override_re and re.search(override_re, f"{text} {url}", flags=re.IGNORECASE):
        score += 6
    return score


def score_solution_link(url: str, text: str, assignment: str, override_re: Optional[str]) -> int:
    blob = f"{lower_text(text)} {lower_text(url)}"
    score = 0
    if assignment.lower() in blob:
        score += 4
    for kw in ("solution", "canonical", "instructor", "staff"):
        if kw in blob:
            score += 3
    for kw in ("download", "archive", "zip", "tar"):
        if kw in blob:
            score += 2
    if looks_like_archive(url):
        score += 2
    if override_re and re.search(override_re, f"{text} {url}", flags=re.IGNORECASE):
        score += 8
    return score


def score_download_link(url: str, text: str, assignment: str, override_re: Optional[str]) -> int:
    blob = f"{lower_text(text)} {lower_text(url)}"
    score = 0
    if assignment.lower() in blob:
        score += 3
    for kw in ("download", "archive", "zip", "tar", "files", "submission"):
        if kw in blob:
            score += 2
    if looks_like_archive(url):
        score += 2
    if override_re and re.search(override_re, f"{text} {url}", flags=re.IGNORECASE):
        score += 8
    return score


def choose_best(links: Iterable[Tuple[str, str]], scorer) -> Optional[Tuple[str, str, int]]:
    best = None
    for url, text in links:
        sc = scorer(url, text)
        if sc <= 0:
            continue
        if best is None or sc > best[2]:
            best = (url, text, sc)
    return best


def extract_cookies_for_requests(context, session: requests.Session) -> None:
    for c in context.cookies():
        session.cookies.set(
            c["name"],
            c["value"],
            domain=c.get("domain"),
            path=c.get("path", "/"),
        )


def request_html(session: requests.Session, url: str, timeout: int = 8) -> Optional[str]:
    try:
        r = session.get(url, timeout=timeout)
    except Exception:
        return None
    if r.status_code >= 400:
        return None
    ctype = (r.headers.get("Content-Type") or "").lower()
    if "html" not in ctype and "text" not in ctype:
        return None
    return r.text


def extract_links_from_html(base_url: str, html: str) -> List[Tuple[str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    links: List[Tuple[str, str]] = []
    for a in soup.select("a[href]"):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        txt = normalize_spaces(a.get_text(" ", strip=True))
        links.append((joined_url(base_url, href), txt))
    return links


def parse_links(html: str, base_url: str) -> List[Tuple[str, str]]:
    soup = BeautifulSoup(html, "html.parser")
    links: List[Tuple[str, str]] = []
    for a in soup.select("a[href]"):
        href = (a.get("href") or "").strip()
        if not href:
            continue
        links.append((joined_url(base_url, href), normalize_spaces(a.get_text(" ", strip=True))))
    return links


def open_link(page, url: str, timeout_ms: int) -> None:
    page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
    try:
        page.wait_for_load_state("domcontentloaded", timeout=min(timeout_ms, 15000))
    except PlaywrightTimeoutError:
        pass


def build_context(browser, session_state_path: pathlib.Path, use_session_cache: bool):
    if use_session_cache and session_state_path.exists():
        try:
            return browser.new_context(
                accept_downloads=True,
                storage_state=str(session_state_path),
            )
        except Exception:
            pass
    return browser.new_context(accept_downloads=True)


def find_authenticate_as_link(html: str, base_url: str, auth_user: str) -> Optional[str]:
    soup = BeautifulSoup(html, "html.parser")
    target = lower_text(auth_user)
    for tr in soup.select("tr"):
        tds = tr.find_all("td")
        if not tds:
            continue
        row_cells = [lower_text(td.get_text(" ", strip=True)) for td in tds]
        if target not in row_cells:
            continue
        if any(x in " ".join(row_cells) for x in ("-canonical", "-student")):
            continue
        for a in tr.select("a[href]"):
            txt = lower_text(a.get_text(" ", strip=True))
            if txt == "as" or "authenticateas" in lower_text(a.get("href", "")):
                return joined_url(base_url, a.get("href", ""))
    return None


def submit_authenticate_as_form(page, auth_user: str, timeout_ms: int) -> bool:
    # The post-login "authenticate as" page uses forms, not links.
    auth = lower_text(auth_user)
    forms = page.locator("form[action*='PerformLogin']")
    total = forms.count()
    for i in range(total):
        f = forms.nth(i)
        try:
            campus = lower_text(f.locator("input[name='campusUID']").first.input_value())
        except Exception:
            continue
        # Must be exact account only (e.g., t35brown), not t35brown-canonical/student.
        if campus != auth or "-" in campus:
            continue
        submit = f.locator("input[type='submit'],button[type='submit']").first
        if submit.count() == 0:
            continue
        log(f"[2/7] Clicking authenticate-as row for exact campusUID={campus}")
        before_url = page.url
        try:
            submit.click(timeout=5000)
        except Exception:
            continue
        try:
            page.wait_for_load_state("domcontentloaded", timeout=min(timeout_ms, 15000))
        except PlaywrightTimeoutError:
            pass
        page.wait_for_timeout(1000)
        # If URL didn't change, treat this as a likely failed attempt and keep searching.
        if page.url != before_url or "authenticate as one of the users" not in lower_text(page.content()):
            return True
    return False


def is_authenticate_as_page(page) -> bool:
    try:
        return page.locator("form[action*='PerformLogin'] input[name='campusUID']").count() > 0
    except Exception:
        return False


def find_instructor_course_link(html: str, base_url: str, course_hint: Optional[str]) -> Optional[str]:
    links = parse_links(html, base_url)
    hint = lower_text(course_hint or "")
    best = None
    for u, t in links:
        lu = lower_text(u)
        lt = lower_text(t)
        if "/view/instructor/course.jsp" not in lu:
            continue
        score = 0
        if hint and hint in lt:
            score += 10
        if "cs798" in lt or "cs798" in lu:
            score += 5
        if best is None or score > best[1]:
            best = (u, score)
    return best[0] if best else None


def find_project_overview_link_for_assignment(html: str, base_url: str, assignment: str) -> Optional[str]:
    soup = BeautifulSoup(html, "html.parser")
    target = lower_text(assignment)
    for tr in soup.select("table tr"):
        tds = tr.find_all("td")
        if not tds:
            continue
        last_text = lower_text(tds[-1].get_text(" ", strip=True))
        if last_text != target:
            continue
        for a in tr.select("a[href]"):
            txt = lower_text(a.get_text(" ", strip=True))
            href = lower_text(a.get("href", ""))
            if txt == "view" and "/view/instructor/project.jsp" in href:
                return joined_url(base_url, a.get("href", ""))
    return None


def find_student_project_link(html: str, base_url: str, student_query: str) -> Optional[str]:
    soup = BeautifulSoup(html, "html.parser")
    tables = soup.find_all("table")
    if not tables:
        return None
    table = tables[0]  # user specified first of two tables
    q_tokens = [t for t in lower_text(student_query).split() if t]
    q_blob = " ".join(q_tokens)

    def tok_norm(t: str) -> str:
        t = re.sub(r"[^a-z0-9]", "", t.lower())
        # Common variant: fatimah <-> fatima, etc.
        if len(t) > 3 and t.endswith("h"):
            return t[:-1]
        return t

    q_norm = [tok_norm(t) for t in q_tokens]
    best: Optional[Tuple[str, int]] = None
    for tr in table.select("tr"):
        tds = tr.find_all("td")
        if len(tds) < 3:
            continue
        name_text = lower_text(tds[1].get_text(" ", strip=True))
        account_link = tr.select_one("a[href*='studentProject.jsp']")
        if not account_link:
            continue
        account_text = lower_text(account_link.get_text(" ", strip=True))
        if any(x in account_text for x in ("-canonical", "-student")):
            continue
        row_blob = f"{name_text} {account_text}"
        row_tokens = [tok_norm(t) for t in re.findall(r"[a-z0-9]+", row_blob)]
        row_set = set(row_tokens)

        exact_hits = sum(1 for t in q_tokens if t in row_blob)
        norm_hits = sum(1 for t in q_norm if t in row_set)

        # Fuzzy fallback for near spellings.
        fuzzy = int(100 * difflib.SequenceMatcher(None, q_blob, row_blob).ratio())

        if q_tokens and exact_hits == 0 and norm_hits == 0 and fuzzy < 40:
            continue

        score = exact_hits * 12 + norm_hits * 10 + fuzzy
        if len(q_tokens) > 1 and all(t in (name_text + " " + account_text) for t in q_tokens):
            score += 10
        href = joined_url(base_url, account_link.get("href", ""))
        if best is None or score > best[1]:
            best = (href, score)
    return best[0] if best else None


def find_top_download_link(html: str, base_url: str) -> Optional[str]:
    soup = BeautifulSoup(html, "html.parser")
    for tr in soup.select("table tr"):
        link = tr.select_one("a[href*='DownloadSubmission']")
        if link:
            return joined_url(base_url, link.get("href", ""))
        for a in tr.select("a[href]"):
            if lower_text(a.get_text(" ", strip=True)) == "download":
                return joined_url(base_url, a.get("href", ""))
    return None


def extract_student_slug_from_student_project_page(html: str, fallback_query: str) -> str:
    soup = BeautifulSoup(html, "html.parser")
    h2 = soup.find("h2")
    if h2:
        txt = normalize_spaces(h2.get_text(" ", strip=True))
        # Example: "Masuda Fatima : m47fatim"
        m = re.search(r":\s*([a-zA-Z0-9_.-]+)\s*$", txt)
        if m:
            return re.sub(r"[^a-zA-Z0-9._-]+", "_", m.group(1)).lower()
    return re.sub(r"[^a-zA-Z0-9]+", "_", fallback_query).strip("_").lower()


def find_canonical_student_project_link(html: str, base_url: str) -> Optional[str]:
    soup = BeautifulSoup(html, "html.parser")
    tables = soup.find_all("table")
    if not tables:
        return None
    table = tables[0]
    for tr in table.select("tr"):
        a = tr.select_one("a[href*='studentProject.jsp']")
        if not a:
            continue
        acct = lower_text(a.get_text(" ", strip=True))
        if acct.endswith("-canonical"):
            return joined_url(base_url, a.get("href", ""))
    return None


def crawl_for_best_link(
    session: requests.Session,
    start_url: str,
    base_url: str,
    max_pages: int,
    scorer,
) -> Optional[str]:
    queue = [start_url]
    seen = set()
    best: Optional[Tuple[str, int]] = None

    while queue and len(seen) < max_pages:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        log(f"[crawl] {len(seen)}/{max_pages}: {cur}")
        html = request_html(session, cur)
        if html is None:
            continue
        links = extract_links_from_html(cur, html)
        for url, text in links:
            if not same_host(base_url, url):
                continue
            s = scorer(url, text)
            if s > 0 and (best is None or s > best[1]):
                best = (url, s)
            if url not in seen and len(queue) < max_pages * 3:
                # only chase likely relevant pages
                blob = lower_text(url + " " + text)
                if any(k in blob for k in ("assign", "student", "submission", "download", "result", "course", "user")):
                    queue.append(url)
    return best[0] if best else None


def download_file(session: requests.Session, url: str, out_path: pathlib.Path) -> pathlib.Path:
    r = session.get(url, stream=True, timeout=60)
    r.raise_for_status()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(out_path.name + ".part")
    first_bytes = b""
    with open(tmp_path, "wb") as f:
        for chunk in r.iter_content(chunk_size=65536):
            if chunk:
                if len(first_bytes) < 1024:
                    need = 1024 - len(first_bytes)
                    first_bytes += chunk[:need]
                f.write(chunk)

    # Bail out early if server returned an HTML page instead of archive bytes.
    ctype = (r.headers.get("Content-Type") or "").lower()
    if "text/html" in ctype or first_bytes.lstrip().startswith(b"<!DOCTYPE html") or first_bytes.lstrip().startswith(b"<html"):
        final_html = out_path.with_suffix(".html")
        tmp_path.replace(final_html)
        raise RuntimeError(
            f"download URL returned HTML instead of archive: {url} (saved to {final_html})"
        )

    final_path = out_path
    if final_path.suffix == "":
        ext = infer_archive_extension(
            r.headers.get("Content-Type", ""),
            r.headers.get("Content-Disposition", ""),
            first_bytes,
        )
        if ext:
            final_path = out_path.with_name(out_path.name + ext)
    tmp_path.replace(final_path)
    return final_path


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.init_encrypted_password:
        init_encrypted_password_file(DEFAULT_ENCRYPTED_PASSWORD_FILE.resolve())
        return 0

    if not args.assignment:
        die("missing --assignment")
    assignment = args.assignment.strip()
    if not ASSIGNMENT_RE.match(assignment):
        die("--assignment must match a[0-9]+ (examples: a1, a2, a10)")
    if not args.student:
        die("missing --student")

    config = load_config(args.config)

    out_root = pathlib.Path(args.out_dir).resolve()
    assignment_root = out_root / assignment
    solution_root = assignment_root / "solution"
    student_slug = re.sub(r"[^a-zA-Z0-9]+", "_", args.student).strip("_").lower()
    student_root = assignment_root / f"student_{student_slug}"
    artifacts_root = assignment_root / "artifacts"
    diff_path = assignment_root / "diff.patch"
    debug_dir = pathlib.Path(args.debug_dir).resolve()
    assignment_root.mkdir(parents=True, exist_ok=True)
    artifacts_root.mkdir(parents=True, exist_ok=True)

    username = args.username
    if not username:
        username = input("Marmoset/ADFS username: ").strip()
    if not username:
        die("missing username: set --username / MARMOSET_USER, or enter when prompted")
    session_state_path = pathlib.Path(args.session_state).expanduser().resolve()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=args.headless)
        context = build_context(browser, session_state_path, use_session_cache=(not args.no_session_cache))
        page = context.new_page()

        if args.no_session_cache:
            log("[1/7] Session cache disabled; doing full login")
        else:
            log(f"[1/7] Trying cached session from {session_state_path}")

        page.goto(DEFAULT_BASE_URL, timeout=args.timeout_ms, wait_until="domcontentloaded")
        if page_needs_login(page):
            log(f"[1/7] Cached session missing/expired; logging into {DEFAULT_BASE_URL}")
            password = args.password
            if not password and not args.prompt_password:
                password = load_password_from_encrypted_file(DEFAULT_ENCRYPTED_PASSWORD_FILE.resolve())
            if args.prompt_password and not password:
                password = getpass.getpass("Marmoset/ADFS password: ")
            if not password:
                die("missing password")

            perform_login(page, DEFAULT_BASE_URL, username, password, args.timeout_ms, debug_dir=debug_dir)
            if "adfs" in page.url.lower() or page.locator("input[type='password']").count() > 0:
                write_debug_page(page, debug_dir, "login_not_completed")
                die(
                    "Login did not complete (still on SSO page). "
                    "Likely bad credentials, pending/failed Duo MFA, or unexpected SSO flow."
                )
        else:
            log("[1/7] Reused existing authenticated session")

        log("[2/7] Locating instructor context and assignment page")
        current_html = page.content()
        auth_user = username.split("@")[0]
        if is_authenticate_as_page(page):
            log(f"[2/7] Authenticating as {auth_user} via PerformLogin form")
            ok = submit_authenticate_as_form(page, auth_user, args.timeout_ms)
            if not ok:
                write_debug_page(page, debug_dir, "authenticate_as_not_found")
                die(f"Could not locate 'as' form row for {auth_user}.")
            current_html = page.content()
        else:
            as_link = find_authenticate_as_link(current_html, page.url, auth_user)
            if as_link:
                log(f"[2/7] Authenticating as {auth_user}")
                open_link(page, as_link, args.timeout_ms)
                current_html = page.content()

        course_link = find_instructor_course_link(current_html, page.url, args.course)
        if course_link:
            log(f"[2/7] Opening instructor course page: {course_link}")
            open_link(page, course_link, args.timeout_ms)
            current_html = page.content()

        if is_authenticate_as_page(page):
            write_debug_page(page, debug_dir, "authenticate_as_still_visible")
            die("Still on authenticate-as page after attempting login-as t35brown.")

        if not args.no_session_cache:
            session_state_path.parent.mkdir(parents=True, exist_ok=True)
            context.storage_state(path=str(session_state_path))

        project_overview_url = find_project_overview_link_for_assignment(current_html, page.url, assignment)
        if not project_overview_url:
            # fallback to previous heuristic if deterministic parse fails
            dom_links = collect_links_from_page(page, page.url)
            assignment_pick = choose_best(
                dom_links,
                lambda u, t: score_assignment_link(u, t, assignment, args.course, config.get("assignment_link_regex")),
            )
            if assignment_pick:
                project_overview_url = assignment_pick[0]
        if not project_overview_url:
            write_debug_page(page, debug_dir, "assignment_not_found")
            die(f"Could not find assignment row for {assignment} on instructor course page.")

        log(f"[3/7] Opening assignment overview: {project_overview_url}")
        open_link(page, project_overview_url, args.timeout_ms)
        project_html = page.content()

        student_project_url = find_student_project_link(project_html, page.url, args.student)
        if not student_project_url:
            write_debug_page(page, debug_dir, "student_row_not_found")
            die(f"Could not find student row for query '{args.student}' in project table.")
        log(f"[4/7] Opening student project page: {student_project_url}")
        open_link(page, student_project_url, args.timeout_ms)
        student_slug = extract_student_slug_from_student_project_page(page.content(), args.student)
        student_root = assignment_root / f"student_{student_slug}"

        # Extract cookies for requests-based crawling/downloading.
        session = requests.Session()
        session.headers.update({"User-Agent": "marmoset-diff-bot/1.0"})
        extract_cookies_for_requests(context, session)

        current_url = page.url
        log(f"[5/7] Discovering download links from: {current_url}")
        current_html = page.content()
        current_links = parse_links(current_html, current_url)

        # Prefer canonical solution already downloaded.
        have_solution = solution_root.exists() and any(solution_root.rglob("*"))

        solution_download_url: Optional[str] = None
        if not have_solution:
            log("[5/7] Canonical solution not present locally; locating canonical account row")
            canonical_student_project_url = find_canonical_student_project_link(project_html, page.url)
            if canonical_student_project_url:
                open_link(page, canonical_student_project_url, args.timeout_ms)
                solution_download_url = find_top_download_link(page.content(), page.url)
                # return to student page for consistent logs/debug if needed
                open_link(page, student_project_url, args.timeout_ms)
            if not solution_download_url:
                # fallback to old heuristic route
                direct_solution = choose_best(
                    current_links,
                    lambda u, t: score_solution_link(u, t, assignment, config.get("solution_link_regex")),
                )
                if direct_solution:
                    solution_download_url = direct_solution[0]
                else:
                    solution_download_url = crawl_for_best_link(
                        session,
                        start_url=current_url,
                        base_url=DEFAULT_BASE_URL,
                        max_pages=args.max_pages,
                        scorer=lambda u, t: score_solution_link(u, t, assignment, config.get("solution_link_regex")),
                    )

        # Student download URL from topmost row on student project page.
        student_download_url = find_top_download_link(current_html, current_url)
        if not student_download_url:
            log("[5/7] Student bundle not found via studentProject table; trying heuristic crawl")
            student_download_url = crawl_for_best_link(
                session,
                start_url=current_url,
                base_url=DEFAULT_BASE_URL,
                max_pages=args.max_pages,
                scorer=lambda u, t: score_download_link(u, t, assignment, config.get("download_link_regex")),
            )

        browser.close()

    if not student_download_url:
        die(
            "Could not discover student submission download link. "
            "Use --config with download_link_regex/student_link_regex to tighten matching."
        )

    # Download/extract student bundle
    stu_name = href_filename(student_download_url) or f"{assignment}_student_bundle.zip"
    student_archive = artifacts_root / stu_name
    log(f"[6/7] Downloading student archive: {student_download_url}")
    student_archive = download_file(session, student_download_url, student_archive)
    student_extract = student_root
    log(f"[6/7] Extracting student archive -> {student_extract}")
    extract_archive(student_archive, student_extract)

    # Download/extract solution bundle if needed.
    if not have_solution:
        if not solution_download_url:
            die(
                "Could not discover canonical solution download link. "
                "If solution already exists locally, place it under the solution directory and rerun."
            )
        sol_name = href_filename(solution_download_url) or f"{assignment}_solution_bundle.zip"
        solution_archive = artifacts_root / sol_name
        log(f"[6/7] Downloading solution archive: {solution_download_url}")
        solution_archive = download_file(session, solution_download_url, solution_archive)
        log(f"[6/7] Extracting solution archive -> {solution_root}")
        extract_archive(solution_archive, solution_root)
    else:
        solution_archive = None

    diff_text = build_unified_diff(solution_root, student_extract)
    log("[7/7] Writing diff output")
    with open(diff_path, "w", encoding="utf-8") as f:
        f.write(diff_text)

    if not args.keep_archives:
        try:
            student_archive.unlink(missing_ok=True)
            if solution_archive:
                pathlib.Path(solution_archive).unlink(missing_ok=True)
        except Exception:
            pass

    print(f"assignment: {assignment}")
    print(f"student query: {args.student}")
    print(f"student download: {student_download_url}")
    if solution_download_url:
        print(f"solution download: {solution_download_url}")
    else:
        print("solution download: reused local solution directory")
    print(f"solution dir: {solution_root}")
    print(f"student dir:  {student_extract}")
    print(f"diff file:    {diff_path}")
    if not diff_text.strip():
        print("diff status:  no differences found")
    else:
        print("diff status:  differences found")

    print("\nDiff preview (first ~200 lines):")
    preview = "\n".join(diff_text.splitlines()[:200])
    if preview.strip():
        print(preview)
    else:
        print("(no output)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
