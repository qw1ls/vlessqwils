#!/usr/bin/env python3
import base64
import datetime
import io
import json
import os
import random
import re
import signal
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.parse
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/qwilsVPN---UPDATE-/refs/heads/main/sources.txt",
)
WHITELIST_URL = os.getenv("WHITELIST_URL", "").strip()

_RAW_RU_PROXY = os.getenv("RU_EGRESS_PROXY", "188.130.209.213").strip()
if _RAW_RU_PROXY and "://" not in _RAW_RU_PROXY:
    RU_EGRESS_PROXY = f"socks5://{_RAW_RU_PROXY}:1080"
else:
    RU_EGRESS_PROXY = _RAW_RU_PROXY

USE_RU_PROXY_FOR_CHECKS = os.getenv("USE_RU_PROXY_FOR_CHECKS", "1").strip() in ("1", "true", "yes")
USE_CHECKHOST_API = os.getenv("USE_CHECKHOST_API", "1").strip() in ("1", "true", "yes")
CHECKHOST_RU_ONLY = os.getenv("CHECKHOST_RU_ONLY", "1").strip() in ("1", "true", "yes")

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()

WORKING_OUTPUT = os.getenv("OUTPUT_FILE", "working_configs.txt").strip()
RS_JSON_DIR = os.getenv("RS_JSON_DIR", "rs_json_configs").strip()
RS_DOMAINS_FILE = os.getenv("RS_DOMAINS_FILE", "rs_whitelist_domains.txt").strip()
RS_RULES_FILE = os.getenv("RS_RULES_FILE", "rs_routing_rules.json").strip()
RS_BUNDLE_FILE = os.getenv("RS_BUNDLE_FILE", os.path.join(RS_JSON_DIR, "all_rs_configs.json")).strip()
MAX_RS_SERVERS = int(os.getenv("MAX_RS_SERVERS", "100"))
BLACKLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blacklist_local.txt")

TAG_HANDLE = "@qw1lsVPN"
BLACKLIST_AGE_LIMIT = int(os.getenv("BLACKLIST_AGE_LIMIT", str(45 * 60)))

TIMEOUT_PER_URL = float(os.getenv("TIMEOUT_PER_URL", "3.5"))
POP_APP_TIMEOUT = float(os.getenv("POP_APP_TIMEOUT", "4.0"))
TSPU_CHECK_TIMEOUT = float(os.getenv("TSPU_CHECK_TIMEOUT", "3.5"))
MAX_TSPU_LATENCY_MS = float(os.getenv("MAX_TSPU_LATENCY_MS", "1800.0"))
FIFTH_CHECK_TIMEOUT = float(os.getenv("FIFTH_CHECK_TIMEOUT", "3.0"))
MAX_PROBE_LATENCY_MS = float(os.getenv("MAX_PROBE_LATENCY_MS", "1500.0"))

MAX_TCP_PING_MS = float(os.getenv("MAX_TCP_PING_MS", "450"))
TCP_PING_TIMEOUT = MAX_TCP_PING_MS / 1000.0
SPEEDTEST_TIMEOUT = float(os.getenv("SPEEDTEST_TIMEOUT", "4.5"))
MIN_SPEED_MBPS = float(os.getenv("MIN_SPEED_MBPS", "2.5"))
MAX_SANE_SPEED_MBPS = float(os.getenv("MAX_SANE_SPEED_MBPS", "1000.0"))
MIN_TRANSFER_BYTES = int(os.getenv("MIN_TRANSFER_BYTES", "524288"))
MIN_POP_APP_HITS = int(os.getenv("MIN_POP_APP_HITS", "4"))

PING_WORKERS = int(os.getenv("PING_WORKERS", "100"))
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "28"))
THIRD_CHECK_WORKERS = int(os.getenv("THIRD_CHECK_WORKERS", "20"))
FOURTH_CHECK_WORKERS = int(os.getenv("FOURTH_CHECK_WORKERS", "16"))
FIFTH_CHECK_WORKERS = int(os.getenv("FIFTH_CHECK_WORKERS", "14"))
FETCH_WORKERS = int(os.getenv("FETCH_WORKERS", "10"))
XRAY_STARTUP_TIMEOUT = 2.0

MAX_CANDIDATES = int(os.getenv("MAX_CANDIDATES", "0"))
MAX_RUN_SECONDS = int(os.getenv("MAX_RUN_SECONDS", "1500"))

BASE_TEST_URLS = [
    "https://www.gstatic.com/generate_204",
    "https://cp.cloudflare.com/generate_204",
]

POP_APP_CHECKS = [
    ("Cloudflare", "https://cp.cloudflare.com/generate_204", 204, None),
    ("TikTok", "https://www.tiktok.com", 200, "tiktok"),
    ("YouTube", "https://www.youtube.com/generate_204", 204, None),
    ("Telegram", "https://telegram.org", 200, "telegram"),
    ("Instagram", "https://www.instagram.com", 200, "instagram"),
    ("Discord", "https://discord.com", 200, "discord"),
]

# Шаг 4: усиленная проверка обхода DPI/ТСПУ и блокировок
TSPU_CHECKS = [
    ("YouTube", "https://www.youtube.com/generate_204", 204, None),
    ("Discord", "https://discord.com", 200, "discord"),
    ("Telegram", "https://t.me/s/durov", 200, "telegram"),
    ("Cloudflare Trace", "https://1.1.1.1/cdn-cgi/trace", 200, "loc="),
]

# Шаг 5: контрольная проверка стабильности отклика и TLS
FIFTH_STEP_CHECKS = [
    ("Cloudflare Trace", "https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
    ("Google Generate204", "https://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("GitHub", "https://github.com", 200, "github"),
]

# 110 доменов для белого списка (при обращении к ним трафик идёт напрямую без VPN)
DEFAULT_WHITELIST_DOMAINS: list[str] = [
    "gosuslugi.ru", "esia.gosuslugi.ru", "nalog.gov.ru", "nalog.ru", "mos.ru",
    "sberbank.ru", "online.sberbank.ru", "tbank.ru", "alfabank.ru", "vtb.ru",
    "raiffeisen.ru", "gazprombank.ru", "psbank.ru", "sovcombank.ru", "open.ru",
    "pochtabank.ru", "mkb.ru", "unicreditbank.ru", "otkritie.ru", "bcs.ru",
    "yandex.ru", "ya.ru", "mail.ru", "vk.com", "vk.ru", "ok.ru", "dzen.ru",
    "rutube.ru", "kinopoisk.ru", "music.yandex.ru", "disk.yandex.ru", "cloud.mail.ru",
    "ozon.ru", "wildberries.ru", "wb.ru", "avito.ru", "lamoda.ru", "dns-shop.ru",
    "citilink.ru", "mvideo.ru", "eldorado.ru", "megamarket.ru", "kufar.by",
    "hh.ru", "superjob.ru", "rabota.ru", "cian.ru", "domclick.ru",
    "rzd.ru", "aeroflot.ru", "s7.ru", "pobeda.aero", "tutu.ru", "aviasales.ru",
    "pochta.ru", "cdek.ru", "boxberry.ru", "dellin.ru", "pecom.ru",
    "max.ru", "vkvideo.ru", "2gis.ru", "gismeteo.ru", "rp5.ru",
    "rbc.ru", "ria.ru", "tass.ru", "kommersant.ru", "vedomosti.ru",
    "lenta.ru", "gazeta.ru", "iz.ru", "fontanka.ru", "e1.ru",
    "habr.com", "vc.ru", "dtf.ru", "pikabu.ru", "ixbt.com", "3dnews.ru",
    "overclockers.ru", "cnews.ru", "banki.ru", "sravni.ru", "moex.com",
    "cbr.ru", "kremlin.ru", "government.ru", "duma.gov.ru", "mvd.ru",
    "edu.gov.ru", "minzdrav.gov.ru", "rospotrebnadzor.ru", "fssp.gov.ru", "gibdd.ru",
    "kion.ru", "wink.ru", "ivi.ru", "premier.one", "start.ru",
    "litres.ru", "mybook.ru", "chip-dip.ru", "vseinstrumenti.ru", "petrovich.ru",
    "leroymerlin.ru", "lemanapro.ru", "hoff.ru", "kari.com", "sportmaster.ru",
    "apteka.ru", "eapteka.ru", "zdravcity.ru", "rigla.ru", "invitro.ru",
    "gemotest.ru", "helix.ru", "nspd.gov.ru", "rosreestr.gov.ru", "egrn.ru",
]

BLOCK_MARKERS = (
    "заблокирован",
    "доступ ограничен",
    "ограничен по решению",
    "ресурс заблокирован",
    "antizapret",
    "roskomsvoboda",
    "rkn.gov.ru",
    "eais.rkn",
    "страница заблокирована",
)

SPEEDTEST_URLS = [
    "https://speed.cloudflare.com/__down?bytes=5000000",
    "https://raw.githubusercontent.com/BitDoctor/speed-test-file/refs/heads/master/5mb.txt",
]
BLOCKED_COUNTRIES = {"JP", "VN", "AF", "IR", "TM", "CN", "KR"}

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
checkhost_cache: dict[str, bool] = {}
checkhost_lock = Lock()
ru_nodes_cache: Optional[list[str]] = None
country_cache: dict[str, tuple[str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}

_session = requests.Session()
_session.headers.update(
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Connection": "close",
    }
)
_retry = Retry(total=1, backoff_factor=0.2, status_forcelist=[429, 500, 502, 503])
_adapter = HTTPAdapter(max_retries=_retry, pool_connections=40, pool_maxsize=40)
_session.mount("http://", _adapter)
_session.mount("https://", _adapter)


def log(msg: str) -> None:
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def time_left(started_at: float) -> bool:
    return (time.monotonic() - started_at) < MAX_RUN_SECONDS


def load_whitelist_domains() -> list[str]:
    domains: list[str] = []
    seen: set[str] = set()
    for d in DEFAULT_WHITELIST_DOMAINS:
        clean = d.strip().lower().lstrip(".")
        if clean and clean not in seen:
            seen.add(clean)
            domains.append(clean)

    if WHITELIST_URL:
        try:
            r = _session.get(WHITELIST_URL, timeout=10)
            if r.status_code == 200:
                for line in r.text.splitlines():
                    clean = line.strip().lower().lstrip(".")
                    if not clean or clean.startswith("#"):
                        continue
                    domain_part = clean.split()[0]
                    if "." in domain_part and domain_part not in seen:
                        seen.add(domain_part)
                        domains.append(domain_part)
        except Exception:
            pass
    return domains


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


def country_code_to_flag(code: str) -> str:
    if not code or len(code) != 2 or not code.isalpha():
        return "🌐"
    c = code.upper()
    return chr(ord(c[0]) + 0x1F1A5) + chr(ord(c[1]) + 0x1F1A5)


def _parse_ipapi_com(d: dict):
    if d.get("status") == "success":
        return d.get("country", "Unknown"), d.get("countryCode", "").upper()
    return None


def _parse_ipwho_is(d: dict):
    if d.get("country_code"):
        return d.get("country", "Unknown"), d.get("country_code", "").upper()
    return None


def _parse_freeipapi(d: dict):
    if d.get("countryCode"):
        return d.get("countryName", "Unknown"), d.get("countryCode", "").upper()
    return None


def get_country_by_ip_or_host(target: str) -> tuple[str, str]:
    ip = resolve_host(target) or target
    if not ip:
        return "Unknown", ""
    with country_lock:
        if ip in country_cache:
            return country_cache[ip]

    providers = [
        (f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", _parse_ipapi_com),
        (f"https://ipwho.is/{ip}", _parse_ipwho_is),
        (f"https://freeipapi.com/api/json/{ip}", _parse_freeipapi),
    ]
    random.shuffle(providers)
    for url, parser in providers:
        try:
            r = requests.get(url, timeout=2.5)
            if r.status_code == 200:
                res = parser(r.json())
                if res and res[1]:
                    with country_lock:
                        country_cache[ip] = res
                    return res
        except Exception:
            continue

    res = ("Unknown", "")
    with country_lock:
        country_cache[ip] = res
    return res


def detect_exit_location(line: str) -> tuple[str, str]:
    hp = extract_host_port(line)
    fallback_host = hp[0] if hp else ""
    outbound = _line_to_outbound(line)
    if not outbound:
        return get_country_by_ip_or_host(fallback_host)

    socks_port = get_free_port()
    proc, cfg = _spawn_xray(outbound, socks_port)
    if not proc:
        return get_country_by_ip_or_host(fallback_host)

    exit_ip: Optional[str] = None
    try:
        if wait_for_port(socks_port):
            socks_proxies = {
                "http": f"socks5h://127.0.0.1:{socks_port}",
                "https": f"socks5h://127.0.0.1:{socks_port}",
            }
            for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
                try:
                    r = requests.get(ip_url, proxies=socks_proxies, timeout=3.0)
                    cand = (r.text or "").strip()
                    if r.status_code == 200 and cand and len(cand) <= 64:
                        exit_ip = cand
                        break
                except requests.RequestException:
                    continue
    finally:
        _stop_xray(proc, cfg)

    if exit_ip:
        loc = get_country_by_ip_or_host(exit_ip)
        if loc[1]:
            return loc
    return get_country_by_ip_or_host(fallback_host)


def load_blacklist() -> None:
    global blacklist_dict
    blacklist_dict = {}
    if not os.path.exists(BLACKLIST_FILE):
        return
    now = int(time.time())
    try:
        with open(BLACKLIST_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parts = line.rsplit(":", 2)
                if len(parts) != 3:
                    continue
                h, p, ts = parts
                try:
                    p_int, ts_int = int(p), int(ts)
                except ValueError:
                    continue
                if now - ts_int <= BLACKLIST_AGE_LIMIT:
                    blacklist_dict[(h, p_int)] = ts_int
    except OSError:
        pass


def is_blacklisted(host: str, port: int) -> bool:
    with blacklist_lock:
        ts = blacklist_dict.get((host, port))
        if ts is None:
            return False
        if int(time.time()) - ts > BLACKLIST_AGE_LIMIT:
            del blacklist_dict[(host, port)]
            return False
        return True


def add_to_blacklist_local(host: str, port: int) -> None:
    key = (host, port)
    with blacklist_lock:
        if key in blacklist_dict:
            return
        blacklist_dict[key] = int(time.time())


def save_blacklist() -> None:
    now = int(time.time())
    with blacklist_lock:
        snapshot = {k: ts for k, ts in blacklist_dict.items() if now - ts <= BLACKLIST_AGE_LIMIT}
    try:
        with open(BLACKLIST_FILE, "w", encoding="utf-8") as f:
            for (h, p), ts in sorted(snapshot.items()):
                f.write(f"{h}:{p}:{ts}\n")
    except OSError:
        pass


def clean_config_line(line: str) -> str:
    return re.split(r"[#\s]", line.strip(), maxsplit=1)[0].strip()


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan"):
            if not p.hostname:
                return None
            return p.hostname.lower(), int(p.port or 443)
        if p.scheme == "vmess":
            b64 = cleaned[8:]
            if not b64:
                return None
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            add = data.get("add")
            if not add:
                return None
            return str(add).lower(), int(data.get("port", 443))
    except Exception:
        pass
    return None


def dedup_key(line: str) -> Optional[str]:
    cleaned = clean_config_line(line)
    if not cleaned:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan") and p.hostname:
            qs = urllib.parse.parse_qs(p.query, keep_blank_values=False)
            norm_q = "&".join(f"{k}={','.join(sorted(v))}" for k, v in sorted(qs.items()))
            return f"{p.scheme}|{p.username}|{p.hostname.lower()}|{int(p.port or 443)}|{norm_q}"
        if p.scheme == "vmess":
            b64 = cleaned[8:]
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            add = str(data.get("add", "")).lower()
            port = int(data.get("port", 443))
            uid = str(data.get("id", ""))
            net = str(data.get("net", "tcp"))
            sni = str(data.get("sni") or data.get("host") or "")
            if add and uid:
                return f"vmess|{uid}|{add}|{port}|{net}|{sni}"
    except Exception:
        pass
    return cleaned


def _build_stream_settings(query: dict, fallback_host: str) -> dict:
    raw_net = (query.get("type", ["tcp"])[0] or "tcp").lower()
    network = "ws" if raw_net == "websocket" else ("httpupgrade" if raw_net == "httpupgrade" else raw_net)
    security = (query.get("security", ["none"])[0] or "none").lower()
    sni = query.get("sni", query.get("host", [fallback_host]))[0]
    fp = query.get("fp", [""])[0]
    stream: dict = {"network": network}

    if security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "fingerprint": fp or "chrome",
            "serverName": sni,
            "publicKey": query.get("pbk", [""])[0],
            "shortId": query.get("sid", [""])[0],
            "spiderX": query.get("spx", [""])[0],
        }
    elif security == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni,
            "fingerprint": fp or "chrome",
            "allowInsecure": False,
        }

    if network == "ws":
        stream["wsSettings"] = {
            "path": query.get("path", ["/"])[0],
            "headers": {"Host": query.get("host", [sni])[0]},
        }
    elif network == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": query.get("path", ["/"])[0],
            "host": query.get("host", [sni])[0],
        }
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": query.get("serviceName", [""])[0],
            "multiMode": query.get("mode", [""])[0] == "multi",
        }
    elif network in ("h2", "http"):
        stream["network"] = "h2"
        stream["httpSettings"] = {
            "path": query.get("path", ["/"])[0],
            "host": [query.get("host", [sni])[0]],
        }
    elif network == "xhttp":
        stream["xhttpSettings"] = {
            "path": query.get("path", ["/"])[0],
            "host": query.get("host", [sni])[0],
        }
        if "mode" in query:
            stream["xhttpSettings"]["mode"] = query["mode"][0]
        if "extra" in query:
            try:
                stream["xhttpSettings"]["extra"] = json.loads(urllib.parse.unquote(query["extra"][0]))
            except Exception:
                pass

    return stream


def parse_vless_to_outbound(line: str, tag: str) -> dict:
    p = urllib.parse.urlparse(line)
    query = urllib.parse.parse_qs(p.query)
    user: dict = {"id": urllib.parse.unquote(p.username or ""), "encryption": "none"}
    if flow := query.get("flow", [""])[0]:
        user["flow"] = flow
    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": p.hostname, "port": int(p.port or 443), "users": [user]}]
        },
        "streamSettings": _build_stream_settings(query, p.hostname or ""),
    }


def parse_vmess_to_outbound(line: str, tag: str) -> dict:
    b64 = line[8:].split("#")[0]
    b64 += "=" * (-len(b64) % 4)
    data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
    raw_net = str(data.get("net", "tcp")).lower()
    net = "ws" if raw_net == "websocket" else ("httpupgrade" if raw_net == "httpupgrade" else raw_net)
    stream: dict = {"network": net}
    if data.get("tls") == "tls":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": data.get("sni") or data.get("host", ""),
            "allowInsecure": False,
        }
    if net == "ws":
        stream["wsSettings"] = {
            "path": data.get("path", "/"),
            "headers": {"Host": data.get("host", "")},
        }
    elif net == "httpupgrade":
        stream["httpupgradeSettings"] = {
            "path": data.get("path", "/"),
            "host": data.get("host") or data.get("sni") or data.get("add", ""),
        }
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": data.get("path", "")}
    return {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": data.get("add"),
                    "port": int(data.get("port", 443)),
                    "users": [
                        {
                            "id": data.get("id"),
                            "alterId": int(data.get("aid", 0) or 0),
                            "security": "auto",
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream,
    }


def parse_trojan_to_outbound(line: str, tag: str) -> dict:
    p = urllib.parse.urlparse(line)
    query = urllib.parse.parse_qs(p.query)
    if "security" not in query:
        query["security"] = ["tls"]
    return {
        "tag": tag,
        "protocol": "trojan",
        "settings": {
            "servers": [
                {
                    "address": p.hostname,
                    "port": int(p.port or 443),
                    "password": urllib.parse.unquote(p.username or ""),
                }
            ]
        },
        "streamSettings": _build_stream_settings(query, p.hostname or ""),
    }


def _line_to_outbound(line: str, tag: str = "test") -> Optional[dict]:
    cleaned = clean_config_line(line)
    try:
        if cleaned.startswith("vless://"):
            return parse_vless_to_outbound(cleaned, tag)
        if cleaned.startswith("vmess://"):
            return parse_vmess_to_outbound(cleaned, tag)
        if cleaned.startswith("trojan://"):
            return parse_trojan_to_outbound(cleaned, tag)
    except Exception:
        pass
    return None


def build_whitelist_domains_list(whitelist_domains: list[str]) -> list[str]:
    formatted: list[str] = []
    seen: set[str] = set()
    for d in whitelist_domains:
        clean = d.strip().lower().lstrip(".")
        if not clean:
            continue
        entry = f"domain:{clean}"
        if entry not in seen:
            seen.add(entry)
            formatted.append(entry)
    return formatted


def build_xray_config_with_whitelist(line: str, whitelist_domains: list[str]) -> Optional[dict]:
    """Собирает полный JSON Xray: домены из белого списка идут через direct, остальной трафик — через proxy."""
    outbound = _line_to_outbound(line, tag="proxy")
    if not outbound:
        return None

    domain_entries = build_whitelist_domains_list(whitelist_domains)
    return {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": 10808,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": True},
            },
            {
                "tag": "http-in",
                "port": 10809,
                "listen": "127.0.0.1",
                "protocol": "http",
            },
        ],
        "outbounds": [
            outbound,
            {"tag": "direct", "protocol": "freedom"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {
            "domainMatcher": "mph",
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "domain": domain_entries,
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "inboundTag": ["socks-in", "http-in"],
                    "outboundTag": "proxy",
                },
            ],
        },
    }


def tcp_ping(host: str, port: int) -> Optional[float]:
    try:
        start = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(TCP_PING_TIMEOUT)
            sock.connect((host, port))
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = XRAY_STARTUP_TIMEOUT) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect(("127.0.0.1", port))
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _spawn_xray(outbound: dict, socks_port: int):
    config = {
        "inbounds": [{"port": socks_port, "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [outbound],
        "log": {"loglevel": "none"},
    }
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(config, f)
            path = f.name
        proc = subprocess.Popen(
            ["xray", "-config", path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=os.setsid,
        )
        return proc, path
    except OSError:
        return None, None


def _stop_xray(proc, path) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


def _get_checkhost_ru_nodes() -> list[str]:
    global ru_nodes_cache
    if ru_nodes_cache is not None:
        return ru_nodes_cache
    try:
        r = _session.get("https://check-host.net/nodes/hosts", timeout=6.0)
        if r.status_code == 200:
            data = r.json()
            nodes = data.get("nodes", {}) if isinstance(data, dict) else {}
            ru_list = [
                name
                for name, info in nodes.items()
                if isinstance(info, dict)
                and isinstance(info.get("location"), list)
                and len(info["location"]) >= 1
                and str(info["location"][0]).lower() == "ru"
            ]
            ru_nodes_cache = ru_list[:3]
            return ru_nodes_cache
    except Exception:
        pass
    ru_nodes_cache = []
    return []


def check_via_checkhost_tcp(host: str, port: int) -> bool:
    if not USE_CHECKHOST_API:
        return True
    cache_key = f"{host}:{port}"
    with checkhost_lock:
        if cache_key in checkhost_cache:
            return checkhost_cache[cache_key]

    target = f"{host}:{port}"
    params: list[tuple[str, str]] = [("host", target)]
    if CHECKHOST_RU_ONLY:
        ru_nodes = _get_checkhost_ru_nodes()
        if not ru_nodes:
            return True
        for n in ru_nodes:
            params.append(("node", n))
    else:
        params.append(("max_nodes", "3"))

    ok = True
    try:
        r = _session.get("https://check-host.net/check-tcp", params=params, timeout=6.0)
        if r.status_code == 200:
            req_id = r.json().get("request_id")
            if req_id:
                time.sleep(1.5)
                for _ in range(3):
                    res_r = _session.get(f"https://check-host.net/check-result/{req_id}", timeout=6.0)
                    if res_r.status_code == 200:
                        res_json = res_r.json()
                        if isinstance(res_json, dict) and any(v is not None for v in res_json.values()):
                            success_count = 0
                            total_checked = 0
                            for entry in res_json.values():
                                if not isinstance(entry, list) or not entry:
                                    continue
                                first = entry[0]
                                if isinstance(first, dict):
                                    total_checked += 1
                                    if "error" not in first and first.get("ping") is not None:
                                        success_count += 1
                            if total_checked > 0:
                                ok = success_count > 0
                            break
                    time.sleep(1.0)
    except Exception:
        ok = True

    with checkhost_lock:
        checkhost_cache[cache_key] = ok
    return ok


def _probe_url(
    url: str,
    timeout: float,
    expected_status: Optional[int] = None,
    body_marker: Optional[str] = None,
    proxies: Optional[dict[str, str]] = None,
    latency_out: Optional[list[float]] = None,
    strict_host_match: bool = False,
) -> bool:
    t0 = time.perf_counter()
    r = requests.get(url, proxies=proxies, timeout=timeout, allow_redirects=True)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    if expected_status is not None:
        if r.status_code != expected_status:
            return False
    else:
        if not (200 <= r.status_code < 400):
            return False

    final_url_low = (r.url or "").lower()
    if any(bad in final_url_low for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
        return False

    if strict_host_match:
        orig_host = (urllib.parse.urlparse(url).hostname or "").lower().removeprefix("www.")
        final_host = (urllib.parse.urlparse(r.url or "").hostname or "").lower().removeprefix("www.")
        if orig_host and final_host and orig_host != final_host and not final_host.endswith("." + orig_host):
            return False

    if r.status_code != 204:
        body_text = r.text or ""
        if len(body_text.strip()) < 32:
            return False
        text_sample = body_text[:32768].lower()
        if any(bad in text_sample for bad in BLOCK_MARKERS):
            return False
        if body_marker and body_marker.lower() not in text_sample:
            return False

    if latency_out is not None:
        latency_out.append(elapsed_ms)
    return True


def _ru_egress_reachable() -> bool:
    if not RU_EGRESS_PROXY or not USE_RU_PROXY_FOR_CHECKS:
        return False
    proxies = {"http": RU_EGRESS_PROXY, "https": RU_EGRESS_PROXY}
    try:
        r = requests.get("https://www.gstatic.com/generate_204", proxies=proxies, timeout=3.0)
        return r.status_code == 204
    except requests.RequestException:
        return False


def _run_xray_url_checks(
    line: str,
    checks: list[tuple[str, str, Optional[int], Optional[str]]],
    timeout: float,
    min_hits: int,
    ru_proxy_active: bool,
    started_at: float,
    max_latency_ms: Optional[float] = None,
    require_all: bool = False,
    check_ru_proxy: bool = True,
    repeat_passes: int = 1,
) -> bool:
    if not time_left(started_at):
        return False
    hp = extract_host_port(line)
    if not hp:
        return False
    host, port = hp
    if is_blacklisted(host, port):
        return False

    outbound = _line_to_outbound(line)
    if not outbound:
        return False

    socks_port = get_free_port()
    proc, cfg = _spawn_xray(outbound, socks_port)
    if not proc:
        return False

    try:
        if not wait_for_port(socks_port):
            add_to_blacklist_local(host, port)
            return False

        socks_proxies = {
            "http": f"socks5h://127.0.0.1:{socks_port}",
            "https": f"socks5h://127.0.0.1:{socks_port}",
        }
        ru_proxies = (
            {"http": RU_EGRESS_PROXY, "https": RU_EGRESS_PROXY}
            if (ru_proxy_active and check_ru_proxy)
            else None
        )

        needed = len(checks) if require_all else min_hits
        hits = 0

        for _, url, exp_status, marker in checks:
            if not time_left(started_at):
                break
            url_ok = True
            for _ in range(max(1, repeat_passes)):
                try:
                    latencies: list[float] = []
                    ok = _probe_url(
                        url,
                        timeout,
                        exp_status,
                        marker,
                        proxies=socks_proxies,
                        latency_out=latencies,
                        strict_host_match=require_all,
                    )
                    if not ok:
                        url_ok = False
                        break
                    if max_latency_ms is not None and latencies and latencies[0] > max_latency_ms:
                        url_ok = False
                        break
                    if ru_proxies and not _probe_url(url, timeout, exp_status, marker, proxies=ru_proxies):
                        url_ok = False
                        break
                except requests.RequestException:
                    url_ok = False
                    break

            if url_ok:
                hits += 1
            elif require_all:
                add_to_blacklist_local(host, port)
                return False

        if hits < needed:
            add_to_blacklist_local(host, port)
            return False
        return True
    except Exception:
        add_to_blacklist_local(host, port)
        return False
    finally:
        _stop_xray(proc, cfg)


# --- Шаг 1: TCP-пинг ---
def quick_reachability_check(line: str) -> Optional[str]:
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0:
        return None
    if is_blacklisted(host, port):
        return None
    ping = tcp_ping(host, port)
    if ping is None or ping > MAX_TCP_PING_MS:
        add_to_blacklist_local(host, port)
        return None
    return original


# --- Шаг 2: Xray-тест и замер скорости ---
def test_and_measure_config(line: str, started_at: float) -> Optional[tuple[str, float]]:
    if not time_left(started_at):
        return None
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0:
        return None
    if is_blacklisted(host, port):
        return None

    outbound = _line_to_outbound(original)
    if not outbound:
        return None

    socks_port = get_free_port()
    proc, cfg = _spawn_xray(outbound, socks_port)
    if not proc:
        return None

    try:
        if not wait_for_port(socks_port):
            add_to_blacklist_local(host, port)
            return None

        socks_proxies = {
            "http": f"socks5h://127.0.0.1:{socks_port}",
            "https": f"socks5h://127.0.0.1:{socks_port}",
        }

        probe_ok = False
        for url in BASE_TEST_URLS:
            try:
                if _probe_url(url, TIMEOUT_PER_URL, proxies=socks_proxies):
                    probe_ok = True
                    break
            except requests.RequestException:
                continue

        if not probe_ok:
            add_to_blacklist_local(host, port)
            return None

        speeds: list[float] = []
        for url in SPEEDTEST_URLS:
            if not time_left(started_at):
                break
            try:
                with requests.get(url, proxies=socks_proxies, timeout=SPEEDTEST_TIMEOUT, stream=True) as r:
                    if r.status_code != 200:
                        continue
                    downloaded = 0
                    start = time.perf_counter()
                    for chunk in r.iter_content(chunk_size=32768):
                        if not chunk:
                            break
                        downloaded += len(chunk)
                        if (time.perf_counter() - start) >= SPEEDTEST_TIMEOUT or downloaded >= 4 * 1024 * 1024:
                            break
                    elapsed = time.perf_counter() - start
                    if downloaded >= MIN_TRANSFER_BYTES and elapsed >= 0.25:
                        mbps = (downloaded * 8.0) / (elapsed * 1_000_000.0)
                        if MIN_SPEED_MBPS <= mbps <= MAX_SANE_SPEED_MBPS:
                            speeds.append(mbps)
            except requests.RequestException:
                continue

        if not speeds:
            add_to_blacklist_local(host, port)
            return None

        return original, round(statistics.median(speeds), 1)
    except Exception:
        add_to_blacklist_local(host, port)
        return None
    finally:
        _stop_xray(proc, cfg)


# --- Шаг 3: Проверка популярных сервисов ---
def pop_apps_check(item: tuple[str, float], ru_proxy_active: bool, started_at: float) -> Optional[tuple[str, float]]:
    line, spd = item
    hp = extract_host_port(line)
    if not hp:
        return None
    host, port = hp

    if not check_via_checkhost_tcp(host, port):
        add_to_blacklist_local(host, port)
        return None

    if _run_xray_url_checks(
        line=line,
        checks=POP_APP_CHECKS,
        timeout=POP_APP_TIMEOUT,
        min_hits=MIN_POP_APP_HITS,
        ru_proxy_active=ru_proxy_active,
        started_at=started_at,
        check_ru_proxy=False,
    ):
        return line, spd
    return None


# --- Шаг 4: Усиленная проверка обхода ТСПУ и блокировок ---
def tspu_bypass_check_4th_step(
    item: tuple[str, float],
    ru_proxy_active: bool,
    started_at: float,
) -> Optional[tuple[str, float]]:
    line, spd = item
    if _run_xray_url_checks(
        line=line,
        checks=TSPU_CHECKS,
        timeout=TSPU_CHECK_TIMEOUT,
        min_hits=len(TSPU_CHECKS),
        ru_proxy_active=ru_proxy_active,
        started_at=started_at,
        max_latency_ms=MAX_TSPU_LATENCY_MS,
        require_all=True,
        check_ru_proxy=False,
        repeat_passes=1,
    ):
        return line, spd
    return None


# --- Шаг 5: Усиленная контрольная проверка стабильности (2 прохода + строгий пинг/задержка) ---
def fifth_step_stability_check(
    item: tuple[str, float],
    ru_proxy_active: bool,
    started_at: float,
) -> Optional[tuple[str, float]]:
    line, spd = item
    hp = extract_host_port(line)
    if not hp:
        return None
    ping2 = tcp_ping(hp[0], hp[1])
    if ping2 is None or ping2 > MAX_TCP_PING_MS:
        add_to_blacklist_local(hp[0], hp[1])
        return None

    if not _run_xray_url_checks(
        line=line,
        checks=FIFTH_STEP_CHECKS,
        timeout=FIFTH_CHECK_TIMEOUT,
        min_hits=len(FIFTH_STEP_CHECKS),
        ru_proxy_active=ru_proxy_active,
        started_at=started_at,
        max_latency_ms=MAX_PROBE_LATENCY_MS,
        require_all=True,
        check_ru_proxy=False,
        repeat_passes=2,
    ):
        return None
    return line, spd


def _extract_configs_from_bytes(raw: bytes, url_hint: str = "") -> list[str]:
    found_lines: list[str] = []

    if raw[:2] == b"PK" or url_hint.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for name in zf.namelist():
                    if name.endswith("/"):
                        continue
                    try:
                        member_bytes = zf.read(name)
                        member_text = member_bytes.decode("utf-8", errors="ignore")
                        found_lines.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", member_text))
                    except Exception:
                        continue
        except Exception:
            pass

    text = raw.decode("utf-8", errors="ignore").strip()
    if not text:
        return found_lines

    found_lines.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", text))

    try:
        clean_b64 = "".join(text.split())
        padded = clean_b64 + "=" * (-len(clean_b64) % 4)
        decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
        found_lines.extend(re.findall(r"(?:vless|vmess|trojan)://[^\s\"'<>]+", decoded))
    except Exception:
        pass

    return found_lines


def fetch_configs_from_source(url: str) -> list[str]:
    proxies = {"http": RU_EGRESS_PROXY, "https": RU_EGRESS_PROXY} if RU_EGRESS_PROXY else None
    raw_bytes = b""
    try:
        with _session.get(url, timeout=(4, 10), stream=True, proxies=proxies) as r:
            if r.status_code == 200:
                content, downloaded, start_time = [], 0, time.time()
                for chunk in r.iter_content(chunk_size=65536):
                    if chunk:
                        content.append(chunk)
                        downloaded += len(chunk)
                    if downloaded > 10 * 1024 * 1024 or (time.time() - start_time) > 15:
                        break
                raw_bytes = b"".join(content)
    except requests.RequestException:
        if proxies:
            try:
                with _session.get(url, timeout=(4, 10), stream=True) as r:
                    if r.status_code == 200:
                        raw_bytes = b"".join(r.iter_content(chunk_size=65536))
            except requests.RequestException:
                return []
        else:
            return []

    if not raw_bytes:
        return []

    found_lines = _extract_configs_from_bytes(raw_bytes, url)
    unique_lines: list[str] = []
    seen: set[str] = set()
    for line in found_lines:
        line = line.strip()
        if line and line not in seen:
            seen.add(line)
            unique_lines.append(line)
    return unique_lines


def get_sources() -> list[str]:
    resp = _session.get(SOURCES_LIST_URL, timeout=12)
    resp.raise_for_status()
    urls = []
    for line in resp.text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for part in line.split():
            if part and not part.startswith("#"):
                urls.append(part.strip())
    log(f"Загружено {len(urls)} источников из {SOURCES_LIST_URL}")
    return urls


def fetch_all_configs_dedup() -> list[str]:
    all_cfgs = []
    source_list = get_sources()
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futures = {ex.submit(fetch_configs_from_source, src): src for src in source_list}
        for future in as_completed(futures):
            src = futures[future]
            try:
                cfgs = future.result()
            except Exception:
                cfgs = []
            log(f"{src} -> {len(cfgs)} конфигов")
            all_cfgs.extend(cfgs)

    log(f"Собрано {len(all_cfgs)} сырых конфигов. Жёстко удаляем дубликаты...")
    unique_by_hp: dict[tuple[str, int], str] = {}
    unique_by_key: dict[str, str] = {}
    for cfg in all_cfgs:
        hp = extract_host_port(cfg)
        dkey = dedup_key(cfg)
        if not hp or not dkey:
            continue
        if hp in unique_by_hp or dkey in unique_by_key:
            continue
        unique_by_hp[hp] = cfg
        unique_by_key[dkey] = cfg

    configs = list(unique_by_key.values())
    log(f"Уникальных конфигов после очистки дублей: {len(configs)}")
    return configs


def rename_config_with_label(line: str, label: str, rs_whitelist: bool = False) -> str:
    cleaned = clean_config_line(line)
    if cleaned.lower().startswith("vmess://"):
        b64 = cleaned[8:]
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            data["ps"] = label
            if rs_whitelist:
                data["rs_wl"] = "1"
            new_b64 = base64.b64encode(
                json.dumps(data, ensure_ascii=False).encode("utf-8")
            ).decode("utf-8")
            return f"vmess://{new_b64}"
        except Exception:
            pass

    if rs_whitelist:
        parsed = urllib.parse.urlparse(cleaned)
        qs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        if not any(k == "rs_wl" for k, _ in qs):
            qs.append(("rs_wl", "1"))
        new_query = urllib.parse.urlencode(qs)
        cleaned = urllib.parse.urlunparse(parsed._replace(query=new_query))

    return f"{cleaned}#{urllib.parse.quote(label)}"


def save_rs_whitelist_artifacts(
    rs_items: list[tuple[str, str, float]],
    whitelist_domains: list[str],
) -> tuple[int, str]:
    domain_entries = build_whitelist_domains_list(whitelist_domains)

    with open(RS_DOMAINS_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(domain_entries) + ("\n" if domain_entries else ""))

    rules_payload = {
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_domains": len(domain_entries),
        "domains": domain_entries,
        "routing_rule": {
            "type": "field",
            "domain": domain_entries,
            "outboundTag": "direct",
        },
    }
    with open(RS_RULES_FILE, "w", encoding="utf-8") as f:
        json.dump(rules_payload, f, ensure_ascii=False, indent=2)

    os.makedirs(RS_JSON_DIR, exist_ok=True)
    for old_name in os.listdir(RS_JSON_DIR):
        old_path = os.path.join(RS_JSON_DIR, old_name)
        if os.path.isfile(old_path) and old_name.endswith(".json"):
            try:
                os.unlink(old_path)
            except OSError:
                pass

    saved = 0
    bundled_configs: list[dict] = []

    for idx, (line, label, spd) in enumerate(rs_items[:MAX_RS_SERVERS], 1):
        xray_cfg = build_xray_config_with_whitelist(line, whitelist_domains)
        if not xray_cfg:
            continue
        config_name = f"#{idx:03d} {label}"
        xray_cfg["remarks"] = config_name

        safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", label).strip("_")[:40] or "server"
        out_path = os.path.join(RS_JSON_DIR, f"{idx:03d}_{safe_name}.json")
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(xray_cfg, f, ensure_ascii=False, indent=2)

        bundled_configs.append(
            {
                "index": idx,
                "name": config_name,
                "label": label,
                "speed_mbps": spd,
                "source_link": clean_config_line(line),
                "config": xray_cfg,
            }
        )
        saved += 1

    bundle_payload = {
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total": len(bundled_configs),
        "whitelist_domains_count": len(domain_entries),
        "configs": bundled_configs,
    }
    with open(RS_BUNDLE_FILE, "w", encoding="utf-8") as f:
        json.dump(bundle_payload, f, ensure_ascii=False, indent=2)

    return saved, RS_BUNDLE_FILE


def upload_to_github_with_retry(content: str, file_path: str) -> bool:
    if not GITHUB_TOKEN or not GITHUB_REPOSITORY:
        return False
    url = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/contents/{file_path}"
    headers = {"Authorization": f"token {GITHUB_TOKEN}"}
    try:
        r = _session.get(url, headers=headers, timeout=15)
        sha = r.json().get("sha") if r.status_code == 200 else None
        data = {
            "message": f"Update {file_path} ({datetime.datetime.now().isoformat()})",
            "content": base64.b64encode(content.encode("utf-8")).decode("utf-8"),
            "branch": BRANCH,
        }
        if sha:
            data["sha"] = sha
        put = _session.put(url, headers=headers, json=data, timeout=25)
        if put.status_code in (200, 201):
            log(f"{file_path} обновлён через GitHub API")
            return True
    except requests.RequestException:
        pass
    return False


def build_subscription_header(server_count: int) -> list[str]:
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    time_str = now_utc.strftime("%H:%M")
    date_str = now_utc.strftime("%d.%m.%Y")
    return [
        "#profile-web-page-url: https://github.com/qw1ls/vlessqwils",
        "#support-url: https://t.me/qw1lsVPN",
        "#profile-title: pockompozor t.me/qw1lsVPN",
        f"#announce: t.me/qw1lsVPN | {server_count} - серверов · последнее обновление: {time_str} {date_str}",
    ]


def main() -> None:
    started_at = time.monotonic()
    load_blacklist()
    whitelist_domains = load_whitelist_domains()
    log(f"Чёрный список: {len(blacklist_dict)} | Белый список доменов: {len(whitelist_domains)}")

    ru_proxy_active = _ru_egress_reachable()
    if RU_EGRESS_PROXY:
        log(f"RU прокси ({RU_EGRESS_PROXY}): {'активен' if ru_proxy_active else 'недоступен'}")

    configs = fetch_all_configs_dedup()
    if MAX_CANDIDATES > 0 and len(configs) > MAX_CANDIDATES:
        random.shuffle(configs)
        configs = configs[:MAX_CANDIDATES]
        log(f"Ограничено до {MAX_CANDIDATES} кандидатов.")
    else:
        random.shuffle(configs)
        log(f"Проверяем все {len(configs)} уникальных конфигов.")

    total = len(configs)
    log(f"Шаг 1/5: TCP-пинг ({PING_WORKERS} потоков, лимит {MAX_TCP_PING_MS} мс) для {total} конфигов...")

    alive = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        futures = {ex.submit(quick_reachability_check, c): c for c in configs}
        for i, future in enumerate(as_completed(futures), 1):
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                alive.append(res)
            if i % 500 == 0 or i == total:
                log(f"  шаг 1 (пинг): {i}/{total}, живых: {len(alive)}")

    if not time_left(started_at):
        log("Лимит времени после шага 1.")
        save_blacklist()
        return

    log(f"Шаг 2/5: Xray-тест и скорость >= {MIN_SPEED_MBPS} Mbps ({len(alive)} конфигов, {MAX_WORKERS} потоков)...")
    measured: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(test_and_measure_config, c, started_at): c for c in alive}
        done = 0
        for future in as_completed(futures):
            done += 1
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                measured.append(res)
            if done % 100 == 0 or done == len(alive):
                log(f"  шаг 2 (xray+скорость): {done}/{len(alive)}, прошло: {len(measured)}")

    if not measured:
        log("Рабочих серверов не найдено после шага 2 — оставляем текущий working_configs.txt без перезаписи.")
        save_blacklist()
        return

    if not time_left(started_at):
        log("Лимит времени перед шагом 3.")
        save_blacklist()
        return

    app_names = ", ".join(name for name, _, _, _ in POP_APP_CHECKS)
    log(
        f"Шаг 3/5: Проверка сервисов ({app_names}) "
        f"в {THIRD_CHECK_WORKERS} потоках (нужно >= {MIN_POP_APP_HITS}/{len(POP_APP_CHECKS)})..."
    )
    checked_apps: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=THIRD_CHECK_WORKERS) as ex:
        futures = {ex.submit(pop_apps_check, item, ru_proxy_active, started_at): item for item in measured}
        done_apps = 0
        for future in as_completed(futures):
            done_apps += 1
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                checked_apps.append(res)
            if done_apps % 50 == 0 or done_apps == len(measured):
                log(f"  шаг 3 (приложения): {done_apps}/{len(measured)}, прошло: {len(checked_apps)}")

    if not checked_apps:
        save_blacklist()
        log("Ни один сервер не прошёл шаг 3 — файл не перезаписан.")
        return

    if not time_left(started_at):
        log("Лимит времени перед шагом 4.")
        save_blacklist()
        return

    log(
        f"Шаг 4/5: Усиленная проверка обхода ТСПУ и блокировок ({len(checked_apps)} конфигов, "
        f"нужно {len(TSPU_CHECKS)}/{len(TSPU_CHECKS)}, <= {MAX_TSPU_LATENCY_MS:.0f} мс, {FOURTH_CHECK_WORKERS} потоков)..."
    )
    checked_tspu: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=FOURTH_CHECK_WORKERS) as ex:
        futures = {
            ex.submit(tspu_bypass_check_4th_step, item, ru_proxy_active, started_at): item
            for item in checked_apps
        }
        done_tspu = 0
        for future in as_completed(futures):
            done_tspu += 1
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                checked_tspu.append(res)
            if done_tspu % 25 == 0 or done_tspu == len(checked_apps):
                log(f"  шаг 4 (ТСПУ): {done_tspu}/{len(checked_apps)}, прошло: {len(checked_tspu)}")

    if not checked_tspu:
        save_blacklist()
        log("Ни один сервер не прошёл шаг 4 — файл не перезаписан.")
        return

    if not time_left(started_at):
        log("Лимит времени перед шагом 5.")
        save_blacklist()
        return

    log(
        f"Шаг 5/5: Контрольная проверка стабильности в 2 прохода (<= {MAX_PROBE_LATENCY_MS:.0f} мс, "
        f"{len(checked_tspu)} конфигов, {FIFTH_CHECK_WORKERS} потоков)..."
    )
    checked: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=FIFTH_CHECK_WORKERS) as ex:
        futures = {
            ex.submit(fifth_step_stability_check, item, ru_proxy_active, started_at): item
            for item in checked_tspu
        }
        done_fifth = 0
        for future in as_completed(futures):
            done_fifth += 1
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                checked.append(res)
            if done_fifth % 20 == 0 or done_fifth == len(checked_tspu):
                log(f"  шаг 5 (стабильность): {done_fifth}/{len(checked_tspu)}, прошло: {len(checked)}")

    save_blacklist()

    if not checked:
        log("Ни один сервер не прошёл шаг 5 — файл не перезаписан.")
        return

    located: list[tuple[float, str, str, str]] = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        fut_map = {
            ex.submit(detect_exit_location, line): (line, spd)
            for line, spd in checked
            if spd >= MIN_SPEED_MBPS and time_left(started_at)
        }
        for fut in as_completed(fut_map):
            line, spd = fut_map[fut]
            try:
                country_name, country_code = fut.result()
            except Exception:
                country_name, country_code = "Unknown", ""
            if country_code in BLOCKED_COUNTRIES:
                continue
            flag = country_code_to_flag(country_code)
            country_display = f"{flag} {country_name}".strip()
            located.append((spd, country_display, line, country_display))

    located.sort(key=lambda x: x[0], reverse=True)

    final_configs: list[str] = []
    rs_items_for_json: list[tuple[str, str, float]] = []

    for idx, (spd, country_display, line, _) in enumerate(located):
        is_rs = idx < MAX_RS_SERVERS
        prefix = "⚡ " if idx < 3 else ""
        rs_prefix = "РС | " if is_rs else ""
        label = f"{rs_prefix}{prefix}{country_display} | {spd:.1f} Mbps | {TAG_HANDLE}"
        final_configs.append(rename_config_with_label(line, label, rs_whitelist=is_rs))
        if is_rs:
            rs_items_for_json.append((line, label, spd))

    if final_configs:
        saved_json_count, bundle_path = save_rs_whitelist_artifacts(rs_items_for_json, whitelist_domains)
        log(
            f"Сохранено РС JSON-конфигов: {saved_json_count} | "
            f"Общий файл: {bundle_path} | "
            f"Доменов в белом списке: {len(whitelist_domains)} ({RS_DOMAINS_FILE}, {RS_RULES_FILE})"
        )

        headers = build_subscription_header(len(final_configs))
        plain_text = "\n".join(headers + final_configs) + "\n"
        with open(WORKING_OUTPUT, "w", encoding="utf-8") as f:
            f.write(plain_text)

        upload_to_github_with_retry(plain_text, WORKING_OUTPUT)
        log(
            f"Готово! Серверов: {len(final_configs)} (из них РС |: {min(len(final_configs), MAX_RS_SERVERS)}) | "
            f"Топ-1: {located[0][1]} ({located[0][0]:.1f} Mbps)"
        )
    else:
        log(f"Ни один сервер не прошёл порог >= {MIN_SPEED_MBPS} Mbps — файл не перезаписан.")


if __name__ == "__main__":
    main()
