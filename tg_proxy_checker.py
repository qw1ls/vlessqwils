#!/usr/bin/env python3
import base64
import datetime
import json
import os
import re
import socket
import statistics
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

PROXY_SOURCES_RAW = os.getenv(
    "PROXY_SOURCES",
    "https://raw.githubusercontent.com/qw1ls/vlessqwils/refs/heads/main/proxyTG.txt",
).strip()

OUTPUT_FILE = os.getenv("TG_OUTPUT_FILE", "working_tg_proxies.txt").strip()
JSON_OUTPUT_FILE = os.getenv("TG_JSON_OUTPUT_FILE", "tg_proxies_clean.json").strip()
MAX_TCP_PING_MS = float(os.getenv("MAX_TCP_PING_MS", "2500"))
TCP_TIMEOUT = MAX_TCP_PING_MS / 1000.0
WORKERS = int(os.getenv("TG_WORKERS", "50"))
SOCKS_TEST_TIMEOUT = float(os.getenv("SOCKS_TEST_TIMEOUT", "5.0"))
TELEGRAPH_CHECK_URL = os.getenv("TELEGRAPH_CHECK_URL", "https://telegra.ph").strip()
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()

_session = requests.Session()
_session.headers.update({"User-Agent": "Mozilla/5.0", "Connection": "close"})
_retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=40, pool_maxsize=40)
_session.mount("http://", _adapter)
_session.mount("https://", _adapter)

country_cache: dict[str, tuple[str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}
stats_lock = Lock()
stats = {
    "tcp_fail": 0,
    "socks_fail": 0,
    "secret_fail": 0,
    "mtproto_fail": 0,
    "ok": 0,
}


def inc_stat(key: str) -> None:
    with stats_lock:
        stats[key] = stats.get(key, 0) + 1


def log(msg: str) -> None:
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    c = code.upper()
    return chr(ord(c[0]) + 0x1F1A5) + chr(ord(c[1]) + 0x1F1A5)


def resolve_host(host: str) -> Optional[str]:
    if not host:
        return None
    try:
        socket.inet_aton(host)
        return host
    except OSError:
        pass
    if host in dns_cache:
        return dns_cache[host]
    try:
        ip = socket.gethostbyname(host)
        dns_cache[host] = ip
        return ip
    except socket.gaierror:
        dns_cache[host] = None
        return None


def get_country(host: str) -> tuple[str, str]:
    ip = resolve_host(host) or host
    if not ip:
        return "Unknown", ""
    with country_lock:
        if ip in country_cache:
            return country_cache[ip]
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", timeout=2.5)
        if r.status_code == 200:
            data = r.json()
            if data.get("status") == "success":
                res = (data.get("country", "Unknown"), str(data.get("countryCode", "")).upper())
                with country_lock:
                    country_cache[ip] = res
                return res
    except Exception:
        pass
    res = ("Unknown", "")
    with country_lock:
        country_cache[ip] = res
    return res


def normalize_raw_line(line: str) -> str:
    s = line.strip()
    if not s or s.startswith("#"):
        return ""
    s = s.split()[0].strip()
    if s.startswith("http://t.me/"):
        s = "https://t.me/" + s[len("http://t.me/") :]
    elif s.startswith("t.me/"):
        s = "https://" + s
    return s


def parse_tg_proxy_link(raw_line: str) -> Optional[dict]:
    s = normalize_raw_line(raw_line)
    if not s:
        return None
    try:
        parsed = urllib.parse.urlparse(s)
    except Exception:
        return None

    scheme = parsed.scheme.lower()
    host_path = f"{parsed.netloc}{parsed.path}".lower()

    if scheme == "tg" and parsed.netloc.lower() in ("proxy", "socks"):
        kind = "socks" if parsed.netloc.lower() == "socks" else "mtproto"
    elif scheme == "https" and parsed.netloc.lower() in ("t.me", "telegram.me", "telegram.dog"):
        path_low = parsed.path.lower().strip("/")
        if path_low == "socks":
            kind = "socks"
        elif path_low == "proxy":
            kind = "mtproto"
        elif path_low == "webproxy":
            kind = "webproxy"
        else:
            return None
    else:
        if "proxy" in host_path:
            kind = "mtproto"
        elif "socks" in host_path:
            kind = "socks"
        else:
            return None

    fixed_query = re.sub(r"&@[^&]*", "", parsed.query)
    qs = urllib.parse.parse_qs(fixed_query, keep_blank_values=False)

    server = (qs.get("server", [""])[0] or "").strip().lower()
    if not server or len(server) > 253:
        return None

    default_port = 1080 if kind == "socks" else 443
    raw_port = (qs.get("port", [str(default_port)])[0] or str(default_port)).strip()
    try:
        port = int(raw_port)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None

    secret = urllib.parse.unquote((qs.get("secret", [""])[0] or "").strip().replace(" ", "+"))
    user = urllib.parse.unquote((qs.get("user", [""])[0] or "").strip())
    password = urllib.parse.unquote((qs.get("pass", [""])[0] or "").strip())

    if kind in ("mtproto", "webproxy") and not secret:
        return None

    if kind == "socks":
        params = [("server", server), ("port", str(port))]
        if user:
            params.append(("user", user))
        if password:
            params.append(("pass", password))
        canonical = f"https://t.me/socks?{urllib.parse.urlencode(params)}"
        dedup = f"socks|{server}|{port}|{user}|{password}"
    elif kind == "webproxy":
        params = [("server", server), ("port", str(port)), ("secret", secret)]
        canonical = f"https://t.me/webproxy?{urllib.parse.urlencode(params)}"
        dedup = f"webproxy|{server}|{port}|{secret}"
    else:
        params = [("server", server), ("port", str(port)), ("secret", secret)]
        canonical = f"https://t.me/proxy?{urllib.parse.urlencode(params)}"
        dedup = f"mtproto|{server}|{port}|{secret}"

    return {
        "kind": kind,
        "server": server,
        "port": port,
        "secret": secret,
        "user": user,
        "pass": password,
        "canonical": canonical,
        "dedup": dedup,
    }


def load_sources_lines() -> list[str]:
    lines: list[str] = []
    sources = [x.strip() for x in re.split(r"[,\s]+", PROXY_SOURCES_RAW) if x.strip()]
    for src in sources:
        if src.startswith(("http://", "https://")):
            try:
                r = _session.get(src, timeout=12)
                if r.status_code == 200:
                    fetched = r.text.splitlines()
                    log(f"Источник {src} -> {len(fetched)} строк")
                    lines.extend(fetched)
            except Exception as e:
                log(f"Ошибка загрузки {src}: {e}")
        elif os.path.exists(src):
            with open(src, "r", encoding="utf-8", errors="ignore") as f:
                fetched = f.read().splitlines()
                log(f"Локальный файл {src} -> {len(fetched)} строк")
                lines.extend(fetched)
    return lines


def tcp_ping_ms(host: str, port: int) -> Optional[float]:
    times: list[float] = []
    for _ in range(2):
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=TCP_TIMEOUT) as sock:
                sock.settimeout(TCP_TIMEOUT)
                times.append((time.perf_counter() - t0) * 1000.0)
        except OSError:
            continue
    if not times:
        return None
    med = round(statistics.median(times), 1)
    return med if med <= MAX_TCP_PING_MS else None


def check_socks_via_telegraph(item: dict) -> bool:
    host = item["server"]
    port = item["port"]
    user = item["user"]
    password = item["pass"]

    auth_url = ""
    if user or password:
        auth_url = f"{urllib.parse.quote(user)}:{urllib.parse.quote(password)}@"

    proxies = {
        "http": f"socks5h://{auth_url}{host}:{port}",
        "https": f"socks5h://{auth_url}{host}:{port}",
    }
    for test_url in (TELEGRAPH_CHECK_URL, "https://cp.cloudflare.com/generate_204"):
        try:
            r = requests.get(test_url, proxies=proxies, timeout=SOCKS_TEST_TIMEOUT)
            if test_url.startswith("https://telegra.ph"):
                if r.status_code == 200 and ("telegraph" in (r.text or "").lower() or len(r.text or "") > 200):
                    return True
            elif r.status_code == 204:
                return True
        except Exception:
            continue
    return False


def is_valid_mtproto_secret(secret: str) -> bool:
    if not secret:
        return False
    if re.fullmatch(r"[0-9a-fA-F]{32,}", secret):
        return True
    try:
        padded = secret + "=" * (-len(secret) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        return len(decoded) >= 16
    except Exception:
        return False


def check_mtproto_handshake(host: str, port: int) -> bool:
    """Проверяет, что MTProto-узел принимает соединение и отвечает на стартовый 64-байтный пакет."""
    try:
        # Стартовый пакет в духе MTProto obfuscated2 (64 байта с ненулевым протокольным маркером)
        packet = bytearray(os.urandom(64))
        packet[56:60] = b"\xef\xef\xef\xef"
        with socket.create_connection((host, port), timeout=min(TCP_TIMEOUT, 3.0)) as sock:
            sock.settimeout(min(TCP_TIMEOUT, 3.0))
            sock.sendall(bytes(packet))
            resp = sock.recv(64)
            return len(resp) > 0
    except OSError:
        return False


def check_single_proxy(item: dict) -> Optional[dict]:
    host = item["server"]
    port = item["port"]

    if host in ("0.0.0.0", "127.0.0.1", "localhost"):
        inc_stat("tcp_fail")
        return None

    ping = tcp_ping_ms(host, port)
    if ping is None:
        inc_stat("tcp_fail")
        return None

    if item["kind"] == "socks":
        if not check_socks_via_telegraph(item):
            inc_stat("socks_fail")
            return None
    else:
        if not is_valid_mtproto_secret(item["secret"]):
            inc_stat("secret_fail")
            return None
        if not check_mtproto_handshake(host, port):
            inc_stat("mtproto_fail")
            return None

    inc_stat("ok")
    country_name, country_code = get_country(host)
    flag = country_code_to_flag(country_code)
    country_label = f"{flag} {country_name}".strip()
    kind_tag = "SOCKS5" if item["kind"] == "socks" else ("WEBPROXY" if item["kind"] == "webproxy" else "MTPROTO")
    title = f"{kind_tag} | {country_label} | {ping:.0f}ms | @qw1lsVPN"
    formatted_link = f"{item['canonical']}#{urllib.parse.quote(title, safe='')}"

    return {
        "kind": item["kind"],
        "title": title,
        "server": host,
        "port": port,
        "ping_ms": ping,
        "country": country_name,
        "country_code": country_code,
        "link": formatted_link,
        "raw_link": item["canonical"],
    }


def upload_to_github(content: str, file_path: str) -> None:
    if not GITHUB_TOKEN or not GITHUB_REPOSITORY:
        return
    url = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/contents/{file_path}"
    headers = {"Authorization": f"token {GITHUB_TOKEN}"}
    try:
        r = _session.get(url, headers=headers, timeout=15)
        sha = r.json().get("sha") if r.status_code == 200 else None
        payload = {
            "message": f"Update {file_path} ({datetime.datetime.now().isoformat()})",
            "content": base64.b64encode(content.encode("utf-8")).decode("utf-8"),
            "branch": BRANCH,
        }
        if sha:
            payload["sha"] = sha
        _session.put(url, headers=headers, json=payload, timeout=25)
    except Exception:
        pass


def main() -> None:
    raw_lines = load_sources_lines()
    unique_items: list[dict] = []
    seen_dedup: set[str] = set()

    for line in raw_lines:
        parsed = parse_tg_proxy_link(line)
        if not parsed:
            continue
        if parsed["dedup"] in seen_dedup:
            continue
        seen_dedup.add(parsed["dedup"])
        unique_items.append(parsed)

    log(f"Всего строк: {len(raw_lines)} | Уникальных TG-прокси после очистки дублей: {len(unique_items)}")

    working: list[dict] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futures = {ex.submit(check_single_proxy, item): item for item in unique_items}
        for fut in as_completed(futures):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                working.append(res)

    working.sort(key=lambda x: (x["ping_ms"], x["kind"], x["server"]))

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    header = [
        "#profile-title: TG Proxies @qw1lsVPN",
        f"#announce: t.me/qw1lsVPN | рабочих прокси: {len(working)} · обновлено: {now_utc.strftime('%H:%M %d.%m.%Y')} UTC",
    ]
    out_text = "\n".join(header + [w["link"] for w in working]) + "\n"

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(out_text)

    json_payload = {
        "updated_at": now_utc.isoformat(),
        "total_input_lines": len(raw_lines),
        "unique_checked": len(unique_items),
        "working_count": len(working),
        "stats": stats,
        "proxies": working,
    }
    with open(JSON_OUTPUT_FILE, "w", encoding="utf-8") as f:
        json.dump(json_payload, f, ensure_ascii=False, indent=2)

    upload_to_github(out_text, OUTPUT_FILE)
    log(
        f"Готово! Рабочих прокси: {len(working)} "
        f"(tcp_fail={stats['tcp_fail']}, socks_fail={stats['socks_fail']}, "
        f"secret_fail={stats['secret_fail']}, mtproto_fail={stats['mtproto_fail']})"
    )


if __name__ == "__main__":
    main()
