#!/usr/bin/env python3
import base64
import copy
import datetime
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
import urllib.parse
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
from typing import Optional

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SOURCES_LIST_URL = os.getenv(
    "SOURCES_LIST_URL",
    "https://raw.githubusercontent.com/qw1ls/vlessqwils/refs/heads/main/sources.txt",
)
WHITELIST_URL = os.getenv("WHITELIST_URL", "").strip()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY", "").strip()
BRANCH = os.getenv("BRANCH", "main").strip()

SUB_TITLE = os.getenv("SUB_TITLE", "Pockompozop JSON t.me/qw1lsVPN").strip()
SUB_DESC = os.getenv(
    "SUB_DESC",
    "t.me/qw1lsVPN | время обновления | JSON конфигурации нужны для скрытия сервера от РКН макс не работает! | SNI - рабочие РФ сайты",
).strip()

WORKING_OUTPUT = os.getenv("OUTPUT_FILE", "working_configs.txt").strip()
SAFE_OUTPUT = os.getenv("SAFE_OUTPUT_FILE", "safe_configs.txt").strip()
HAPP_JSON_FILE = os.getenv("HAPP_JSON_FILE", "happ_servers.json").strip()
SAFE_JSON_FILE = os.getenv("SAFE_JSON_FILE", "safe_servers.json").strip()
MAX_PER_COUNTRY = int(os.getenv("MAX_PER_COUNTRY", "20"))
SECURITY_WORKERS = int(os.getenv("SECURITY_WORKERS", "14"))
SECURITY_TIMEOUT = float(os.getenv("SECURITY_TIMEOUT", "4.0"))
MAX_SAFE_LATENCY_MS = float(os.getenv("MAX_SAFE_LATENCY_MS", "2600.0"))
BLACKLIST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "blacklist_local.txt")

# Кандидаты RU-сайтов для предварительной проверки под Reality / TLS SNI
RU_SNI_CANDIDATES = [
    d.strip()
    for d in os.getenv(
        "RU_SNI_CANDIDATES",
        "gosuslugi.ru,yandex.ru,ozon.ru,vk.com,sberbank.ru,tbank.ru,wildberries.ru,avito.ru,rutube.ru,kinopoisk.ru,dzen.ru,mail.ru,rzd.ru,mos.ru,dns-shop.ru",
    ).split(",")
    if d.strip()
]
REALITY_SNI_EXPAND = os.getenv("REALITY_SNI_EXPAND", "1").strip() == "1"
REALITY_SNI_TOP_N = int(os.getenv("REALITY_SNI_TOP_N", "3"))
RU_SNI_PROBE_TIMEOUT = float(os.getenv("RU_SNI_PROBE_TIMEOUT", "3.0"))
REALITY_SNI_CHECK_TIMEOUT = float(os.getenv("REALITY_SNI_CHECK_TIMEOUT", "3.5"))

TAG_HANDLE = "@qw1lsVPN"
EU_FLAG = "🇪🇺"
MOBILE_WL_FLAG = "📱"
SAFE_BADGE = "🛡️ безопасный"
DISCLAIMER_SUFFIX = "автор не гарантирует ПОЛНОЙ безопасности!"
BLACKLIST_AGE_LIMIT = int(os.getenv("BLACKLIST_AGE_LIMIT", str(45 * 60)))

WHITE_TEST_DOMAINS = [
    "www.youtube.com",
    "discord.com",
    "web.telegram.org",
    "www.google.com",
]
WHITE_THRESHOLD = int(os.getenv("WHITE_THRESHOLD", "2"))
WHITE_DOMAIN_TIMEOUT = float(os.getenv("WHITE_DOMAIN_TIMEOUT", "4.0"))

TIMEOUT_PER_URL = float(os.getenv("TIMEOUT_PER_URL", "4.0"))
POP_APP_TIMEOUT = float(os.getenv("POP_APP_TIMEOUT", "4.5"))
TSPU_CHECK_TIMEOUT = float(os.getenv("TSPU_CHECK_TIMEOUT", "4.5"))
MAX_TSPU_LATENCY_MS = float(os.getenv("MAX_TSPU_LATENCY_MS", "3500.0"))
FIFTH_CHECK_TIMEOUT = float(os.getenv("FIFTH_CHECK_TIMEOUT", "4.0"))
MAX_PROBE_LATENCY_MS = float(os.getenv("MAX_PROBE_LATENCY_MS", "3200.0"))

MAX_TCP_PING_MS = float(os.getenv("MAX_TCP_PING_MS", "650"))
WHITE_MAX_TCP_PING_MS = float(os.getenv("WHITE_MAX_TCP_PING_MS", "1400"))
TCP_PING_TIMEOUT = max(MAX_TCP_PING_MS, WHITE_MAX_TCP_PING_MS) / 1000.0
SPEEDTEST_TIMEOUT = float(os.getenv("SPEEDTEST_TIMEOUT", "5.0"))
MIN_SPEED_MBPS = float(os.getenv("MIN_SPEED_MBPS", "1.5"))
WHITE_MIN_SPEED_MBPS = float(os.getenv("WHITE_MIN_SPEED_MBPS", "0.8"))
MAX_SANE_SPEED_MBPS = float(os.getenv("MAX_SANE_SPEED_MBPS", "1000.0"))
MIN_TRANSFER_BYTES = int(os.getenv("MIN_TRANSFER_BYTES", "262144"))
MIN_POP_APP_HITS = int(os.getenv("MIN_POP_APP_HITS", "3"))
MIN_TSPU_HITS = int(os.getenv("MIN_TSPU_HITS", "3"))
MIN_FIFTH_HITS = int(os.getenv("MIN_FIFTH_HITS", "2"))

PING_WORKERS = int(os.getenv("PING_WORKERS", "100"))
MAX_WORKERS = int(os.getenv("MAX_WORKERS", "28"))
THIRD_CHECK_WORKERS = int(os.getenv("THIRD_CHECK_WORKERS", "20"))
FOURTH_CHECK_WORKERS = int(os.getenv("FOURTH_CHECK_WORKERS", "16"))
FIFTH_CHECK_WORKERS = int(os.getenv("FIFTH_CHECK_WORKERS", "14"))
FETCH_WORKERS = int(os.getenv("FETCH_WORKERS", "10"))
XRAY_STARTUP_TIMEOUT = 2.5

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

TSPU_CHECKS = [
    ("YouTube", "https://www.youtube.com/generate_204", 204, None),
    ("Discord", "https://discord.com", 200, "discord"),
    ("Telegram", "https://t.me/s/durov", 200, "telegram"),
    ("Cloudflare Trace", "https://1.1.1.1/cdn-cgi/trace", 200, "loc="),
]

FIFTH_STEP_CHECKS = [
    ("Cloudflare Trace", "https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
    ("Google Generate204", "https://connectivitycheck.gstatic.com/generate_204", 204, None),
    ("GitHub", "https://github.com", 200, "github"),
]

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

# Базовый шаблон Xray JSON для обычных серверов
XRAY_BASE_TEMPLATE: dict = {
    "dns": {
        "tag": "dns_inbound",
        "hosts": {
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "lkfl2.nalog.ru": "213.24.64.175",
            "lknpd.nalog.ru": "213.24.64.181",
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "common.dot.dns.yandex.net": ["77.88.8.8", "77.88.8.1"],
        },
        "servers": [
            "https://one.one.one.one/dns-query",
            "https://dns.google/dns-query",
            {
                "address": "https://common.dot.dns.yandex.net/dns-query",
                "domains": [
                    "geosite:category-ru",
                    "regexp:\\.ru$",
                    "regexp:\\.su$",
                    "regexp:\\.xn--p1ai$",
                    "regexp:\\.xn--p1acf$",
                    "regexp:\\.xn--p1ag$",
                    "geosite:private",
                ],
            },
        ],
        "disableCache": False,
        "queryStrategy": "UseIPv4",
        "disableFallback": False,
    },
    "log": {"loglevel": "none"},
    "stats": {},
    "policy": {
        "levels": {
            "8": {
                "connIdle": 300,
                "handshake": 4,
                "uplinkOnly": 2,
                "downlinkOnly": 2,
            }
        },
        "system": {
            "statsOutboundUplink": True,
            "statsOutboundDownlink": True,
        },
    },
    "routing": {
        "rules": [
            {
                "port": "53",
                "type": "field",
                "network": "udp",
                "outboundTag": "dns-out",
            },
            {
                "type": "field",
                "domain": ["domain:one.one", "domain:dns.google"],
                "outboundTag": "proxy",
            },
            {
                "ip": ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"],
                "type": "field",
                "outboundTag": "proxy",
            },
            {
                "type": "field",
                "domain": ["domain:yandex.net"],
                "outboundTag": "direct",
            },
            {
                "ip": ["77.88.8.8", "77.88.8.1"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": ["domain:oneme.ru", "domain:max.ru"],
                "outboundTag": "block",
            },
            {
                "type": "field",
                "domain": [
                    "domain:t-bank-app.ru",
                    "domain:tbank.ru",
                    "domain:tinkoff.ru",
                    "domain:sberbank.ru",
                    "domain:vtb.ru",
                    "domain:otpbank.ru",
                    "domain:alfabank.ru",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": [
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                    "ff00::/8",
                    "87.240.128.0/18",
                    "93.186.224.0/20",
                    "95.163.32.0/19",
                    "185.32.248.0/22",
                ],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": [
                    "domain:local",
                    "domain:localhost",
                    "domain:vk.ru",
                    "domain:vkuser.net",
                    "domain:vk-analytics.ru",
                    "domain:vk.com",
                    "domain:userapi.com",
                    "domain:vkuserphoto.ru",
                    "domain:okcdn.ru",
                    "domain:avito.ru",
                    "domain:uxfeedback.ru",
                    "domain:vtb.ru",
                    "domain:gosuslugi.ru",
                    "domain:gov.ru",
                    "domain:nlhfd1.icloud-content.com",
                    "domain:hc-avto.ru",
                    "domain:drive2.ru",
                    "domain:ozonru.me",
                    "domain:voskhod.ru",
                    "domain:avito.st",
                    "domain:yandexadexchange.net",
                    "domain:api.oneme.ru",
                    "domain:sdk-api.apptracer.ru",
                    "domain:tracker-api.vk-analytics.ru",
                    "domain:i.oneme.ru",
                    "domain:ipv4-internet.yandex.net",
                    "domain:iitrust.ru",
                    "domain:2gis.com",
                    "domain:img.hhcdn.ru",
                    "domain:ozon.ru",
                    "domain:ozonusercontent.com",
                    "domain:ozone.ru",
                    "domain:dns-shop.ru",
                    "domain:kinopoisk.ru",
                    "domain:yandex.com",
                    "domain:yandex.ru",
                    "domain:yandex.net",
                    "domain:yandex.st",
                    "domain:vk.me",
                    "domain:mail.ru",
                    "domain:paywb.com",
                    "domain:wb.ru",
                    "domain:wbbasket.ru",
                    "domain:wildberries.ru",
                    "domain:geobasket.ru",
                    "domain:icmp0.ru",
                    "domain:rtbcdn.ru",
                    "domain:rutube.ru",
                    "domain:yastatic.net",
                    "domain:skcrtxr.com",
                    "domain:weborama.fr",
                    "domain:weborama-tech.ru",
                    "domain:hh.ru",
                    "domain:yadro.ru",
                    "domain:vkuseraudio.ru",
                    "domain:2gis.ru",
                    "domain:vkusvill.ru",
                    "domain:5ka.ru",
                    "domain:emex.ru",
                    "domain:megamarket.tech",
                    "domain:lemanapro.ru",
                    "domain:lamoda.ru",
                    "domain:lmcdn.ru",
                    "domain:megamarket.ru",
                    "domain:5ka-cdn.x5static.net",
                    "domain:x5media.ru",
                    "domain:x5.ru",
                    "domain:magnit.ru",
                    "domain:chizhik.club",
                    "domain:vkuseraudio.net",
                    "domain:static-storage.net",
                    "domain:naydex.net",
                    "domain:samokat.ru",
                    "domain:servicepipe.ru",
                    "domain:tochka.com",
                    "domain:gismeteo.ru",
                    "domain:gismeteo.st",
                    "domain:auto.ru",
                    "domain:bmwclub.ru",
                    "domain:cdn-tinkoff.ru",
                    "domain:alfabank.ru",
                    "domain:nspk.ru",
                    "domain:tinkoffinsurance.ru",
                    "domain:detmir.ru",
                    "domain:elpts.ru",
                    "domain:ok.ru",
                    "domain:kdl.ru",
                    "domain:ostrovok.ru",
                    "domain:fastrovok.net",
                    "domain:edna.ru",
                    "domain:aeroflot.ru",
                    "domain:online-express.ru",
                    "domain:r-express.ru",
                    "domain:rzd.ru",
                    "domain:flypobeda.ru",
                    "domain:pushkinmuseum.art",
                    "domain:mxat.ru",
                    "domain:drom.ru",
                    "domain:flavii.ru",
                    "domain:tevas.team",
                    "domain:lecar.ru",
                    "domain:vseinstrumenti.ru",
                    "domain:servicepipe.tech",
                    "domain:krraero.ru",
                    "domain:rostics.ru",
                    "domain:citydrive.ru",
                    "domain:kuper.ru",
                    "domain:farpost.ru",
                    "domain:amediateka.ru",
                    "domain:tutu.ru",
                    "domain:opti-24.ru",
                    "domain:dom.ru",
                    "domain:cdek.ru",
                    "domain:tinkoff.ru",
                    "domain:t-static.ru",
                    "domain:tencent.mm",
                    "domain:dixy.ru",
                    "domain:yandex-net.ru",
                    "domain:xn--80ajghhoc2aj1c8b.xn--p1ai",
                    "domain:serving-sys.ru",
                    "domain:dzen.ru",
                    "domain:imgsmail.ru",
                    "domain:nalog.ru",
                    "domain:sputnik.ru",
                    "domain:mosenergosbyt.ru",
                    "domain:spb.ru",
                    "domain:mos.ru",
                    "domain:mcs-school.ru",
                    "domain:mts.ru",
                    "domain:ivi.ru",
                    "domain:av.ru",
                    "domain:pochta.ru",
                    "domain:leknsk.ru",
                    "domain:avtodor-tr.ru",
                    "domain:avto.ru",
                    "domain:trudvsem.ru",
                    "domain:rambler.ru",
                    "domain:sbrf.ru",
                    "domain:efin.ru",
                    "domain:wheely.mobi",
                    "domain:wheely.app",
                    "domain:rdgw.fiverok.ru",
                    "domain:oneme.ru",
                    "domain:trace-flow.ru",
                    "domain:adriver.ru",
                    "domain:rustore.ru",
                    "domain:dbankcloud.ru",
                    "domain:ya.ru",
                    "domain:max.ru",
                    "domain:bk6bba-resources.ru",
                    "domain:glopro.ru",
                    "domain:rn-card.ru",
                    "domain:licard.com",
                    "domain:mvideo.ru",
                    "domain:photo.auto.ru",
                    "domain:genotek.ru",
                    "domain:click.ru",
                    "domain:gu-st.ru",
                    "domain:sberazs.ru",
                    "domain:webim.ru",
                    "domain:trbcdn.net",
                    "domain:otpbank.ru",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": ["185.73.194.0/24", "185.73.195.0/24"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "protocol": ["bittorrent"],
                "outboundTag": "direct",
            },
            {
                "port": "22",
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": [
                    "avito.st",
                    "geosite:category-ru",
                    "regexp:.*\\.ru$",
                    "regexp:.*\\.xn--p1ai$",
                    "regexp:.*\\.xn--p1acf$",
                    "regexp:.*\\.xn--p1ag$",
                ],
                "outboundTag": "direct",
            },
            {
                "ip": ["geoip:private"],
                "type": "field",
                "outboundTag": "direct",
            },
            {
                "type": "field",
                "domain": ["geosite:private"],
                "outboundTag": "direct",
            },
            {
                "ip": ["geoip:ru"],
                "type": "field",
                "outboundTag": "direct",
            },
        ],
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
    },
    "inbounds": [
        {
            "tag": "socks",
            "port": 10808,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": True, "auth": "noauth"},
            "sniffing": {
                "enabled": True,
                "routeOnly": False,
                "destOverride": ["http", "tls", "quic"],
            },
        },
        {
            "tag": "http",
            "port": 10809,
            "listen": "127.0.0.1",
            "protocol": "http",
            "settings": {"allowTransparent": False},
            "sniffing": {
                "enabled": True,
                "routeOnly": False,
                "destOverride": ["http", "tls", "quic"],
            },
        },
    ],
    "outbounds": [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {"domainStrategy": "UseIPv4"},
        },
        {
            "tag": "block",
            "protocol": "blackhole",
        },
        {
            "tag": "dns-out",
            "protocol": "dns",
        },
    ],
}

# Шаблон Xray JSON для white list серверов (мобильный LTE/5G профиль с xhttp packet-up)
XRAY_MOBILE_WHITELIST_TEMPLATE: dict = {
    "dns": {
        "tag": "dns_inbound",
        "hosts": {
            "domain:googleapis.cn": "googleapis.com",
            "dns.google": ["8.8.8.8", "8.8.4.4"],
            "one.one.one.one": ["1.1.1.1", "1.0.0.1"],
            "common.dot.dns.yandex.net": ["77.88.8.8", "77.88.8.1"],
        },
        "queryStrategy": "UseIPv4",
        "disableCache": False,
        "disableFallback": False,
        "servers": [
            "https://common.dot.dns.yandex.net/dns-query",
            "https://one.one.one.one/dns-query",
            "https://dns.google/dns-query",
            {
                "address": "1.1.1.1",
                "domains": [],
                "port": 53,
            },
            {
                "address": "8.8.8.8",
                "domains": [],
                "port": 53,
            },
        ],
    },
    "inbounds": [
        {
            "listen": "127.0.0.1",
            "port": 10808,
            "protocol": "socks",
            "settings": {
                "accounts": [
                    {
                        "pass": "7k7LC4mor5H9",
                        "user": "happ-socks",
                    }
                ],
                "auth": "password",
                "udp": True,
                "userLevel": 8,
            },
            "sniffing": {
                "destOverride": ["http", "tls", "quic"],
                "enabled": True,
            },
            "tag": "socks",
        },
        {
            "listen": "127.0.0.1",
            "port": 10809,
            "protocol": "http",
            "settings": {
                "allowTransparent": False,
                "userLevel": 8,
            },
            "sniffing": {
                "destOverride": ["http", "tls", "quic"],
                "enabled": True,
            },
            "tag": "http",
        },
        {
            "listen": "127.0.0.1",
            "port": 11111,
            "protocol": "dokodemo-door",
            "settings": {
                "address": "127.0.0.1",
            },
            "tag": "metrics_in",
        },
    ],
    "log": {
        "loglevel": "warning",
    },
    "metrics": {
        "tag": "metrics_out",
    },
    "outbounds": [
        {
            "tag": "direct",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": "UseIPv4",
            },
        },
        {
            "tag": "block",
            "protocol": "blackhole",
            "settings": {
                "response": {
                    "type": "http",
                },
            },
        },
        {
            "tag": "dns-out",
            "protocol": "dns",
        },
        {
            "tag": "metrics_out",
            "protocol": "freedom",
        },
    ],
    "policy": {
        "levels": {
            "0": {
                "statsUserDownlink": True,
                "statsUserUplink": True,
            },
            "8": {
                "connIdle": 300,
                "downlinkOnly": 1,
                "handshake": 4,
                "uplinkOnly": 1,
            },
        },
        "system": {
            "statsInboundDownlink": True,
            "statsInboundUplink": True,
            "statsOutboundDownlink": True,
            "statsOutboundUplink": True,
        },
    },
    "remarks": "",
    "routing": {
        "domainMatcher": "hybrid",
        "domainStrategy": "IPIfNonMatch",
        "rules": [
            {
                "inboundTag": ["metrics_in"],
                "outboundTag": "metrics_out",
            },
            {
                "inboundTag": ["socks"],
                "outboundTag": "proxy",
                "port": "53",
            },
            {
                "network": "udp",
                "outboundTag": "dns-out",
                "port": "53",
            },
            {
                "ip": ["77.88.8.8", "77.88.8.1", "8.8.8.8"],
                "outboundTag": "direct",
                "port": "53",
            },
            {
                "ip": ["geoip:private", "geoip:ru"],
                "outboundTag": "direct",
            },
            {
                "domain": [
                    "geosite:private",
                    "geosite:category-ru",
                    "regexp:.*\\.ru$",
                ],
                "outboundTag": "direct",
            },
        ],
    },
    "stats": {},
}

blacklist_dict: dict[tuple[str, int], int] = {}
blacklist_lock = Lock()
country_cache: dict[str, tuple[str, str]] = {}
country_lock = Lock()
dns_cache: dict[str, Optional[str]] = {}
diag_lock = Lock()
diag_shown = 0
xray_bin_cache: Optional[str] = None
active_sni_pool: list[str] = []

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


def log_diag(msg: str) -> None:
    global diag_shown
    with diag_lock:
        if diag_shown < 12:
            diag_shown += 1
            log(f"[DIAG] {msg}")


def _is_valid_uuid(val: str) -> bool:
    if not val or not isinstance(val, str):
        return False
    try:
        u = uuid.UUID(val.strip())
        return str(u) == val.strip().lower()
    except (ValueError, AttributeError):
        return False


def _is_valid_domain(val: str) -> bool:
    if not val or not isinstance(val, str):
        return False
    d = val.strip().lower().lstrip(".")
    if len(d) < 4 or len(d) > 253 or "." not in d:
        return False
    if re.search(r"[\s/\\:?#@!$&*()+=\[\]{}|<>\"']", d):
        return False
    return True


def probe_single_ru_sni(domain: str, timeout: float = RU_SNI_PROBE_TIMEOUT) -> Optional[tuple[str, float]]:
    clean_domain = domain.strip().lower().lstrip(".")
    if not clean_domain:
        return None
    try:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["h2", "http/1.1"])

        t0 = time.perf_counter()
        with socket.create_connection((clean_domain, 443), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=clean_domain) as tls_sock:
                if tls_sock.version() != "TLSv1.3":
                    return None
                alpn = tls_sock.selected_alpn_protocol()
                if alpn not in ("h2", "http/1.1"):
                    return None
        tls_ms = (time.perf_counter() - t0) * 1000.0

        resp = requests.head(
            f"https://{clean_domain}/",
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0.0.0"},
        )
        final_low = (resp.url or "").lower()
        if any(bad in final_low for bad in ("zapret", "blocked", "censored", "rkn", "captive")):
            return None
        if resp.status_code >= 500:
            return None

        return clean_domain, round(tls_ms, 1)
    except Exception:
        return None


def select_working_ru_sni_pool() -> list[str]:
    if not REALITY_SNI_EXPAND or not RU_SNI_CANDIDATES:
        return []

    log(f"Предварительная проверка {len(RU_SNI_CANDIDATES)} RU-сайтов для SNI (TLS 1.3 + H2)...")
    working: list[tuple[str, float]] = []
    with ThreadPoolExecutor(max_workers=min(12, len(RU_SNI_CANDIDATES))) as ex:
        fut_map = {ex.submit(probe_single_ru_sni, d): d for d in RU_SNI_CANDIDATES}
        for fut in as_completed(fut_map):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                working.append(res)

    working.sort(key=lambda x: x[1])
    for dom, ms in working:
        log(f"  [SNI OK] {dom} -> TLS 1.3 за {ms:.1f} мс")

    selected = [dom for dom, _ in working[:REALITY_SNI_TOP_N]]
    if not selected:
        selected = RU_SNI_CANDIDATES[:REALITY_SNI_TOP_N]
        log(f"Не удалось подтвердить TLS 1.3 ни у одного кандидата, берём запасной пул: {', '.join(selected)}")
    else:
        log(f"Отобраны лучшие RU-сайты для SNI ({len(selected)} шт.): {', '.join(selected)}")
    return selected


def find_xray_binary() -> Optional[str]:
    global xray_bin_cache
    if xray_bin_cache is not None:
        return xray_bin_cache or None

    candidates = [
        os.environ.get("XRAY_BIN", "").strip(),
        shutil.which("xray") or "",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "xray"),
        os.path.join(os.getcwd(), "xray"),
        "/usr/local/bin/xray",
        "/usr/bin/xray",
    ]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            xray_bin_cache = c
            return c

    xray_bin_cache = ""
    return None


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


def is_ipv4_literal(value: str) -> bool:
    try:
        socket.inet_aton(value)
        return True
    except OSError:
        return False


def is_private_or_loopback_ip(ip_str: str) -> bool:
    try:
        packed = socket.inet_aton(ip_str)
        b0, b1 = packed[0], packed[1]
        if b0 in (0, 10, 127) or (b0 >= 224):
            return True
        if b0 == 172 and 16 <= b1 <= 31:
            return True
        if b0 == 192 and b1 == 168:
            return True
        if b0 == 100 and 64 <= b1 <= 127:
            return True
        if b0 == 169 and b1 == 254:
            return True
        return False
    except OSError:
        return False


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


def _valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def extract_host_port(line: str) -> Optional[tuple[str, int]]:
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan"):
            if not p.hostname:
                return None
            port = int(p.port or 443)
            if not _valid_port(port):
                return None
            return p.hostname.lower().strip("[]"), port
        if p.scheme == "vmess":
            b64 = cleaned[8:]
            if not b64:
                return None
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            add = str(data.get("add", "")).strip().strip("[]")
            if not add:
                return None
            port = int(data.get("port", 443))
            if not _valid_port(port):
                return None
            return add.lower(), port
    except Exception:
        pass
    return None


def extract_address_port_id(line: str) -> Optional[tuple[str, int, str]]:
    """
    Возвращает нормализованную связку (address, port, id) для проверки дублей и валидности узла.
    """
    cleaned = clean_config_line(line)
    if not cleaned or len(cleaned) > 8192:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        if p.scheme in ("vless", "trojan"):
            host = (p.hostname or "").strip().strip("[]").lower()
            port = int(p.port or 443)
            ident = urllib.parse.unquote(p.username or "").strip()
            if not host or not _valid_port(port) or not ident:
                return None
            if p.scheme == "vless" and not _is_valid_uuid(ident):
                return None
            if p.scheme == "trojan" and len(ident) < 6:
                return None
            return host, port, ident
        if p.scheme == "vmess":
            b64 = cleaned[8:]
            if not b64:
                return None
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if not isinstance(data, dict):
                return None
            host = str(data.get("add", "")).strip().strip("[]").lower()
            port = int(data.get("port", 443))
            ident = str(data.get("id", "")).strip()
            if not host or not _valid_port(port) or not _is_valid_uuid(ident):
                return None
            return host, port, ident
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


def is_vless_reality(line: str) -> bool:
    cleaned = clean_config_line(line)
    if not cleaned.lower().startswith("vless://"):
        return False
    try:
        p = urllib.parse.urlparse(cleaned)
        q = urllib.parse.parse_qs(p.query)
        sec = (q.get("security", [""])[0] or "").strip().lower()
        pbk = (q.get("pbk", [""])[0] or "").strip()
        return sec == "reality" and len(pbk) >= 16
    except Exception:
        return False


def replace_reality_sni(line: str, new_sni: str) -> Optional[str]:
    cleaned = clean_config_line(line)
    if not is_vless_reality(cleaned) or not new_sni:
        return None
    try:
        p = urllib.parse.urlparse(cleaned)
        params = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
        updated: list[tuple[str, str]] = []
        has_sni = False
        for k, v in params:
            if k == "sni":
                updated.append(("sni", new_sni))
                has_sni = True
            elif k == "host" and not v:
                updated.append(("host", new_sni))
            else:
                updated.append((k, v))
        if not has_sni:
            updated.append(("sni", new_sni))
        new_query = urllib.parse.urlencode(updated)
        return urllib.parse.urlunparse(
            (p.scheme, p.netloc, p.path, p.params, new_query, "")
        )
    except Exception:
        return None


def _normalize_network(raw_net: str) -> str:
    n = (raw_net or "tcp").strip().lower()
    if n in ("websocket", "ws"):
        return "ws"
    if n in ("httpupgrade",):
        return "httpupgrade"
    if n in ("grpc", "gun"):
        return "grpc"
    if n in ("h2", "http"):
        return "http"
    if n in ("xhttp", "splithttp"):
        return "xhttp"
    return "tcp"


def _build_stream_settings(query: dict, fallback_host: str) -> dict:
    network = _normalize_network(query.get("type", ["tcp"])[0] or "tcp")
    security = (query.get("security", ["none"])[0] or "none").strip().lower()
    sni = (query.get("sni", query.get("host", [fallback_host]))[0] or fallback_host).strip()
    fp = (query.get("fp", ["chrome"])[0] or "chrome").strip()
    pbk = (query.get("pbk", [""])[0] or "").strip()
    sid = (query.get("sid", [""])[0] or "").strip()
    spx = (query.get("spx", [""])[0] or "").strip()
    path = urllib.parse.unquote((query.get("path", ["/"])[0] or "/").strip()) or "/"
    host_hdr = urllib.parse.unquote((query.get("host", [sni])[0] or sni).strip())

    stream: dict = {"network": network}

    if security == "reality" and pbk:
        stream["security"] = "reality"
        reality_cfg: dict = {
            "fingerprint": fp or "chrome",
            "serverName": sni or fallback_host,
            "publicKey": pbk,
            "shortId": sid,
        }
        if spx:
            reality_cfg["spiderX"] = spx
        stream["realitySettings"] = reality_cfg
    elif security in ("tls", "reality"):
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni or fallback_host,
            "fingerprint": fp or "chrome",
            "allowInsecure": True,
        }
    else:
        stream["security"] = "none"

    if network == "ws":
        ws_cfg: dict = {"path": path}
        if host_hdr:
            ws_cfg["headers"] = {"Host": host_hdr}
        stream["wsSettings"] = ws_cfg
    elif network == "httpupgrade":
        hu_cfg: dict = {"path": path}
        if host_hdr:
            hu_cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = hu_cfg
    elif network == "grpc":
        svc = (query.get("serviceName", [""])[0] or "").strip()
        stream["grpcSettings"] = {
            "serviceName": svc,
            "multiMode": (query.get("mode", [""])[0] or "").lower() == "multi",
        }
    elif network == "http":
        http_cfg: dict = {"path": path}
        if host_hdr:
            http_cfg["host"] = [host_hdr]
        stream["httpSettings"] = http_cfg
    elif network == "xhttp":
        xh_cfg: dict = {"path": path}
        if host_hdr:
            xh_cfg["host"] = host_hdr
        mode = (query.get("mode", [""])[0] or "").strip()
        if mode:
            xh_cfg["mode"] = mode
        stream["xhttpSettings"] = xh_cfg

    return stream


def parse_vless_to_outbound(line: str, tag: str) -> Optional[dict]:
    p = urllib.parse.urlparse(line)
    host = (p.hostname or "").strip().strip("[]")
    port = int(p.port or 443)
    uid = urllib.parse.unquote(p.username or "").strip()
    if not host or not _valid_port(port) or not uid:
        return None

    query = urllib.parse.parse_qs(p.query)
    stream = _build_stream_settings(query, host)
    user: dict = {"id": uid, "encryption": "none"}
    flow = (query.get("flow", [""])[0] or "").strip()
    if flow and stream.get("security") in ("tls", "reality") and stream.get("network") == "tcp":
        user["flow"] = flow

    return {
        "tag": tag,
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": host, "port": port, "users": [user]}]
        },
        "streamSettings": stream,
    }


def parse_vmess_to_outbound(line: str, tag: str) -> Optional[dict]:
    b64 = line[8:].split("#")[0]
    b64 += "=" * (-len(b64) % 4)
    data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
    if not isinstance(data, dict):
        return None

    host = str(data.get("add", "")).strip().strip("[]")
    port = int(data.get("port", 443))
    uid = str(data.get("id", "")).strip()
    if not host or not _valid_port(port) or not uid:
        return None

    net = _normalize_network(str(data.get("net", "tcp")))
    sni = str(data.get("sni") or data.get("host") or host).strip()
    path = str(data.get("path") or "/").strip() or "/"
    h_host = str(data.get("host") or sni).strip()
    fp = str(data.get("fp") or "chrome").strip()
    aid = int(data.get("aid", 0) or 0)
    tls_flag = str(data.get("tls", "")).strip().lower()

    stream: dict = {"network": net}
    if tls_flag in ("tls", "1", "true"):
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": sni,
            "fingerprint": fp or "chrome",
            "allowInsecure": True,
        }
    else:
        stream["security"] = "none"

    if net == "ws":
        ws_cfg: dict = {"path": path}
        if h_host:
            ws_cfg["headers"] = {"Host": h_host}
        stream["wsSettings"] = ws_cfg
    elif net == "httpupgrade":
        hu_cfg: dict = {"path": path}
        if h_host:
            hu_cfg["host"] = h_host
        stream["httpupgradeSettings"] = hu_cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": path, "multiMode": False}
    elif net == "http":
        http_cfg: dict = {"path": path}
        if h_host:
            http_cfg["host"] = [h_host]
        stream["httpSettings"] = http_cfg
    elif net == "xhttp":
        xh_cfg: dict = {"path": path}
        if h_host:
            xh_cfg["host"] = h_host
        stream["xhttpSettings"] = xh_cfg

    return {
        "tag": tag,
        "protocol": "vmess",
        "settings": {
            "vnext": [
                {
                    "address": host,
                    "port": port,
                    "users": [
                        {
                            "id": uid,
                            "alterId": aid,
                            "security": "auto",
                        }
                    ],
                }
            ]
        },
        "streamSettings": stream,
    }


def parse_trojan_to_outbound(line: str, tag: str) -> Optional[dict]:
    p = urllib.parse.urlparse(line)
    host = (p.hostname or "").strip().strip("[]")
    port = int(p.port or 443)
    password = urllib.parse.unquote(p.username or "").strip()
    if not host or not _valid_port(port) or not password:
        return None

    query = urllib.parse.parse_qs(p.query)
    if "security" not in query:
        query["security"] = ["tls"]
    stream = _build_stream_settings(query, host)
    if stream.get("security") == "none":
        stream["security"] = "tls"
        stream["tlsSettings"] = {
            "serverName": host,
            "fingerprint": "chrome",
            "allowInsecure": True,
        }

    return {
        "tag": tag,
        "protocol": "trojan",
        "settings": {
            "servers": [
                {
                    "address": host,
                    "port": port,
                    "password": password,
                }
            ]
        },
        "streamSettings": stream,
    }


def _line_to_outbound(line: str, tag: str = "proxy") -> Optional[dict]:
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


def _extract_server_sni_and_host(line: str, outbound: dict, sni_pool: list[str]) -> str:
    if sni_pool:
        return sni_pool[0]
    stream = outbound.get("streamSettings") or {}
    sec = stream.get("security")
    if sec == "reality":
        sn = (stream.get("realitySettings") or {}).get("serverName")
        if sn and not is_ipv4_literal(sn):
            return sn
    if sec == "tls":
        sn = (stream.get("tlsSettings") or {}).get("serverName")
        if sn and not is_ipv4_literal(sn):
            return sn
    hp = extract_host_port(line)
    if hp and not is_ipv4_literal(hp[0]):
        return hp[0]
    return "gosuslugi.ru"


def build_mobile_whitelist_xray_config(
    line: str,
    outbound: dict,
    remarks: str,
    sni_pool: list[str],
    strict_tls: bool = False,
) -> dict:
    """
    Собирает полный Xray-конфиг для white list сервера по мобильному LTE/5G профилю
    (xhttp + packet-up, socks с happ-socks, http на 10809, metrics на 11111).
    """
    cfg = copy.deepcopy(XRAY_MOBILE_WHITELIST_TEMPLATE)
    cfg["remarks"] = remarks

    hp = extract_host_port(line)
    address = hp[0] if hp else "127.0.0.1"
    port = hp[1] if hp else 443
    active_sni = _extract_server_sni_and_host(line, outbound, sni_pool)

    proto = outbound.get("protocol", "vless")
    vnext = (outbound.get("settings") or {}).get("vnext") or []
    servers_list = (outbound.get("settings") or {}).get("servers") or []

    if proto == "vless" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        uid = u0.get("id", "")
        enc = u0.get("encryption", "none")
        mobile_outbound: dict = {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": address,
                        "port": port,
                        "users": [
                            {
                                "id": uid,
                                "encryption": enc,
                                "level": 8,
                            }
                        ],
                    }
                ]
            },
        }
    elif proto == "vmess" and vnext:
        u0 = (vnext[0].get("users") or [{}])[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "vmess",
            "settings": {
                "vnext": [
                    {
                        "address": address,
                        "port": port,
                        "users": [
                            {
                                "id": u0.get("id", ""),
                                "alterId": int(u0.get("alterId", 0) or 0),
                                "security": u0.get("security", "auto"),
                                "level": 8,
                            }
                        ],
                    }
                ]
            },
        }
    elif proto == "trojan" and servers_list:
        s0 = servers_list[0]
        mobile_outbound = {
            "tag": "proxy",
            "protocol": "trojan",
            "settings": {
                "servers": [
                    {
                        "address": address,
                        "port": port,
                        "password": s0.get("password", ""),
                        "level": 8,
                    }
                ]
            },
        }
    else:
        mobile_outbound = copy.deepcopy(outbound)
        mobile_outbound["tag"] = "proxy"

    orig_stream = outbound.get("streamSettings") or {}
    orig_net = orig_stream.get("network")
    orig_path = "/library/digest/"
    if orig_net == "ws":
        orig_path = (orig_stream.get("wsSettings") or {}).get("path") or orig_path
    elif orig_net == "httpupgrade":
        orig_path = (orig_stream.get("httpupgradeSettings") or {}).get("path") or orig_path
    elif orig_net == "xhttp":
        orig_path = (orig_stream.get("xhttpSettings") or {}).get("path") or orig_path
    elif orig_net == "http":
        orig_path = (orig_stream.get("httpSettings") or {}).get("path") or orig_path
    if not orig_path.startswith("/"):
        orig_path = "/" + orig_path

    orig_sec = orig_stream.get("security")
    if strict_tls and orig_sec == "reality":
        r_cfg = orig_stream.get("realitySettings") or {}
        r_sni = r_cfg.get("serverName") or active_sni
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "serverName": r_sni,
                "fingerprint": r_cfg.get("fingerprint") or "firefox",
                "publicKey": r_cfg.get("publicKey") or "",
                "shortId": r_cfg.get("shortId") or "",
                "spiderX": r_cfg.get("spiderX") or "",
            },
            "xhttpSettings": {
                "mode": "packet-up",
                "host": r_sni,
                "path": orig_path,
                "scMaxConcurrentPosts": 10,
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
            },
        }
    else:
        mobile_outbound["streamSettings"] = {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": active_sni,
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "firefox",
                "publicKey": "",
                "shortId": "",
                "show": False,
                "spiderX": "",
                "allowInsecure": False,
            },
            "xhttpSettings": {
                "mode": "packet-up",
                "host": active_sni,
                "path": orig_path,
                "scMaxConcurrentPosts": 10,
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
                "extra": {
                    "headers": {
                        "Accept": "application/octet-stream,*/*;q=0.8",
                        "Accept-Language": "ru,en;q=0.8",
                        "Cache-Control": "no-store,no-cache",
                        "Origin": f"https://{active_sni}",
                        "Referer": f"https://{active_sni}/notes/",
                        "Sec-Fetch-Dest": "empty",
                        "Sec-Fetch-Mode": "cors",
                        "Sec-Fetch-Site": "same-origin",
                        "User-Agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/131.0.0.0 Safari/537.36"
                        ),
                    },
                    "scMaxBufferedPosts": 100,
                    "scMaxEachPostBytes": "1536-1536",
                    "scMinPostsIntervalMs": "60-75",
                    "scStreamUpServerSecs": "75-210",
                    "seqKey": "part",
                    "seqPlacement": "query",
                    "sessionIDKey": "sid",
                    "sessionIDLength": "26-30",
                    "sessionIDPlacement": "query",
                    "sessionIDTable": "abcdefghijkmnpqrstuvwxyz23456789",
                    "sessionKey": "sid",
                    "sessionPlacement": "query",
                    "uplinkChunkSize": "2048-2048",
                    "uplinkDataKey": "x_data",
                    "uplinkDataPlacement": "cookie",
                    "uplinkHTTPMethod": "GET",
                    "xPaddingBytes": "128-256",
                    "xPaddingHeader": "X-Padding",
                    "xPaddingKey": "x_padding",
                    "xPaddingObfsMode": True,
                    "xPaddingPlacement": "cookie",
                },
            },
        }

    mobile_outbound["mux"] = {
        "enabled": False,
        "concurrency": -1,
        "xudpConcurrency": 8,
        "xudpProxyUDP443": "",
    }

    cfg["outbounds"] = [mobile_outbound] + cfg["outbounds"]
    return cfg


def build_full_xray_config(
    line: str,
    outbound: dict,
    remarks: str,
    is_white: bool,
    sni_pool: list[str],
    strict_tls: bool = False,
) -> dict:
    if is_white:
        return build_mobile_whitelist_xray_config(
            line=line,
            outbound=outbound,
            remarks=remarks,
            sni_pool=sni_pool,
            strict_tls=strict_tls,
        )

    cfg = copy.deepcopy(XRAY_BASE_TEMPLATE)
    cfg["remarks"] = remarks
    proxy_out = copy.deepcopy(outbound)
    proxy_out["tag"] = "proxy"
    if strict_tls and (proxy_out.get("streamSettings") or {}).get("security") == "tls":
        tls_s = (proxy_out.get("streamSettings") or {}).get("tlsSettings") or {}
        tls_s["allowInsecure"] = False
        (proxy_out.get("streamSettings") or {})["tlsSettings"] = tls_s
    cfg["outbounds"] = [proxy_out] + cfg["outbounds"]
    return cfg


def tcp_ping(host: str, port: int, timeout_s: Optional[float] = None) -> Optional[float]:
    try:
        start = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s if timeout_s is not None else TCP_PING_TIMEOUT)
            sock.connect((host, port))
            return (time.perf_counter() - start) * 1000.0
    except OSError:
        return None


def get_free_port() -> int:
    with socket.socket() as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, timeout: float = XRAY_STARTUP_TIMEOUT, proc: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(0.25)
                s.connect(("127.0.0.1", port))
                return True
        except OSError:
            time.sleep(0.08)
    return False


def _spawn_xray_from_full_config(full_cfg: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None, None

    cfg = copy.deepcopy(full_cfg)
    cfg["log"] = {"loglevel": "error"}
    cfg["inbounds"] = [
        {
            "listen": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        }
    ]
    # Оставляем proxy, direct, block, dns-out
    filtered_outbounds = []
    for ob in cfg.get("outbounds") or []:
        if ob.get("tag") not in ("metrics_out",):
            filtered_outbounds.append(ob)
    if not any(ob.get("tag") == "direct" for ob in filtered_outbounds):
        filtered_outbounds.append({"protocol": "freedom", "tag": "direct"})
    cfg["outbounds"] = filtered_outbounds

    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(cfg, f)
            path = f.name
        err_file = tempfile.NamedTemporaryFile(mode="w+", suffix=".log", delete=False, encoding="utf-8")
        err_path = err_file.name
        err_file.close()
        err_handle = open(err_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [xray_bin, "run", "-config", path],
            stdout=subprocess.DEVNULL,
            stderr=err_handle,
            preexec_fn=os.setsid,
        )
        err_handle.close()
        return proc, path, err_path
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, None, None


def _spawn_xray(outbound: dict, http_port: int):
    xray_bin = find_xray_binary()
    if not xray_bin:
        log_diag("xray binary not found in PATH or standard folders")
        return None, None, None

    config = {
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": http_port,
                "protocol": "http",
            }
        ],
        "outbounds": [
            {**outbound, "tag": "proxy"},
            {"protocol": "freedom", "tag": "direct"},
        ],
        "log": {"loglevel": "error"},
    }
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump(config, f)
            path = f.name
        err_file = tempfile.NamedTemporaryFile(mode="w+", suffix=".log", delete=False, encoding="utf-8")
        err_path = err_file.name
        err_file.close()
        err_handle = open(err_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [xray_bin, "run", "-config", path],
            stdout=subprocess.DEVNULL,
            stderr=err_handle,
            preexec_fn=os.setsid,
        )
        err_handle.close()
        return proc, path, err_path
    except OSError as exc:
        log_diag(f"failed to spawn xray ({xray_bin}): {exc}")
        return None, None, None


def _stop_xray(proc, path, err_path: Optional[str] = None) -> None:
    if proc:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass
    for p in (path, err_path):
        if p and os.path.exists(p):
            try:
                os.unlink(p)
            except OSError:
                pass


def _read_err_snippet(err_path: Optional[str]) -> str:
    if not err_path or not os.path.exists(err_path):
        return ""
    try:
        with open(err_path, "r", encoding="utf-8", errors="ignore") as f:
            txt = " | ".join(line.strip() for line in f.readlines() if line.strip())
            return txt[:240]
    except OSError:
        return ""


def check_white_domains_via_proxy(http_port: int, timeout: float = WHITE_DOMAIN_TIMEOUT) -> bool:
    proxies = {
        "http": f"http://127.0.0.1:{http_port}",
        "https": f"http://127.0.0.1:{http_port}",
    }
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,*/*",
    }
    success = 0
    total = len(WHITE_TEST_DOMAINS)
    for idx, domain in enumerate(WHITE_TEST_DOMAINS):
        if success >= WHITE_THRESHOLD:
            return True
        if success + (total - idx) < WHITE_THRESHOLD:
            return False
        try:
            resp = requests.get(
                f"https://{domain}/",
                proxies=proxies,
                timeout=timeout,
                allow_redirects=True,
                verify=False,
                headers=headers,
            )
            if resp.status_code < 600:
                success += 1
        except Exception:
            continue
    return success >= WHITE_THRESHOLD


def detect_exit_location(line: str) -> tuple[str, str]:
    hp = extract_host_port(line)
    fallback_host = hp[0] if hp else ""
    outbound = _line_to_outbound(line)
    if not outbound:
        return get_country_by_ip_or_host(fallback_host)

    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return get_country_by_ip_or_host(fallback_host)

    exit_ip: Optional[str] = None
    try:
        if wait_for_port(http_port, proc=proc):
            http_proxies = {
                "http": f"http://127.0.0.1:{http_port}",
                "https": f"http://127.0.0.1:{http_port}",
            }
            for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"):
                try:
                    r = requests.get(ip_url, proxies=http_proxies, timeout=3.0)
                    cand = (r.text or "").strip()
                    if r.status_code == 200 and cand and len(cand) <= 64:
                        exit_ip = cand
                        break
                except requests.RequestException:
                    continue
    finally:
        _stop_xray(proc, cfg, err_path)

    if exit_ip:
        loc = get_country_by_ip_or_host(exit_ip)
        if loc[1]:
            return loc
    return get_country_by_ip_or_host(fallback_host)


def _probe_url(
    url: str,
    timeout: float,
    expected_status: Optional[int] = None,
    body_marker: Optional[str] = None,
    proxies: Optional[dict[str, str]] = None,
    latency_out: Optional[list[float]] = None,
    verify_ssl: bool = False,
) -> bool:
    t0 = time.perf_counter()
    r = requests.get(url, proxies=proxies, timeout=timeout, allow_redirects=True, verify=verify_ssl)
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

    if r.status_code != 204:
        body_text = r.text or ""
        if len(body_text.strip()) < 16:
            return False
        text_sample = body_text[:32768].lower()
        if any(bad in text_sample for bad in BLOCK_MARKERS):
            return False
        if body_marker and body_marker.lower() not in text_sample:
            return False

    if latency_out is not None:
        latency_out.append(elapsed_ms)
    return True


def _verify_reality_sni_variant(variant_line: str) -> bool:
    outbound = _line_to_outbound(variant_line)
    if not outbound:
        return False
    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return False
    try:
        if not wait_for_port(http_port, proc=proc):
            return False
        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }
        for url in BASE_TEST_URLS:
            try:
                if _probe_url(url, REALITY_SNI_CHECK_TIMEOUT, proxies=http_proxies):
                    return True
            except requests.RequestException:
                continue
        return False
    except Exception:
        return False
    finally:
        _stop_xray(proc, cfg, err_path)


def expand_reality_with_sni_pool(
    located_items: list[tuple[float, str, str, str, bool]],
    sni_pool: list[str],
    started_at: float,
) -> list[tuple[float, str, str, str, bool, Optional[str]]]:
    base_list = [(spd, c_name, c_code, line, is_w, None) for spd, c_name, c_code, line, is_w in located_items]
    if not REALITY_SNI_EXPAND or not sni_pool:
        return base_list

    candidate_variants: list[tuple[float, str, str, str, bool, str]] = []
    for spd, c_name, c_code, line, is_w in located_items:
        if not is_vless_reality(line):
            continue
        for sni in sni_pool:
            var_line = replace_reality_sni(line, sni)
            if var_line and var_line != clean_config_line(line):
                candidate_variants.append((spd, c_name, c_code, var_line, is_w, sni))

    if not candidate_variants or not time_left(started_at):
        return base_list

    verified_lines: set[str] = set()
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, 24)) as ex:
        fut_map = {
            ex.submit(_verify_reality_sni_variant, var_line): var_line
            for _, _, _, var_line, _, _ in candidate_variants
            if time_left(started_at)
        }
        for fut in as_completed(fut_map):
            var_line = fut_map[fut]
            try:
                if fut.result():
                    verified_lines.add(var_line)
            except Exception:
                continue

    if not verified_lines:
        return base_list

    result = list(base_list)
    for spd, c_name, c_code, var_line, is_w, sni in candidate_variants:
        if var_line in verified_lines:
            result.append((spd, c_name, c_code, var_line, is_w, sni))
    return result


def _passes_strict_security_config(line: str) -> bool:
    """
    Строгая проверка узла для безопасных серверов:
    1) только security=reality или security=tls (без открытого трафика / слабых схем / allowInsecure);
    2) валидные address, port, id (UUID для vless/vmess, пароль >= 6 символов для trojan);
    3) для reality обязательны pbk и sni.
    """
    cleaned = clean_config_line(line)
    low = cleaned.lower()
    api_id_port = extract_address_port_id(cleaned)
    if not api_id_port:
        return False
    host, port, ident = api_id_port
    if not host or host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port) or not ident:
        return False

    try:
        if low.startswith("vless://"):
            if not _is_valid_uuid(ident):
                return False
            p = urllib.parse.urlparse(cleaned)
            q = urllib.parse.parse_qs(p.query)
            sec = (q.get("security", [""])[0] or "").strip().lower()
            sni = (q.get("sni", [""])[0] or "").strip()
            pbk = (q.get("pbk", [""])[0] or "").strip()
            allow_ins = (q.get("allowInsecure", ["0"])[0] or "0").strip().lower()
            if allow_ins in ("1", "true"):
                return False
            if sec == "reality":
                return len(pbk) >= 20 and _is_valid_domain(sni) and not is_ipv4_literal(sni)
            if sec == "tls":
                return _is_valid_domain(sni) and not is_ipv4_literal(sni)
            return False

        if low.startswith("trojan://"):
            if len(ident) < 6:
                return False
            p = urllib.parse.urlparse(cleaned)
            q = urllib.parse.parse_qs(p.query)
            sec = (q.get("security", ["tls"])[0] or "tls").strip().lower()
            allow_ins = (q.get("allowInsecure", ["0"])[0] or "0").strip().lower()
            sni = (q.get("sni", [p.hostname or ""])[0] or "").strip()
            return (
                sec == "tls"
                and allow_ins not in ("1", "true")
                and _is_valid_domain(sni)
                and not is_ipv4_literal(sni)
            )

        if low.startswith("vmess://"):
            if not _is_valid_uuid(ident):
                return False
            b64 = cleaned[8:]
            b64 += "=" * (-len(b64) % 4)
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            if not isinstance(data, dict):
                return False
            tls_flag = str(data.get("tls", "")).strip().lower()
            aid = int(data.get("aid", 0) or 0)
            sni = str(data.get("sni") or data.get("host") or "").strip()
            return (
                tls_flag in ("tls", "1", "true")
                and aid <= 4
                and _is_valid_domain(sni)
                and not is_ipv4_literal(sni)
            )
    except Exception:
        return False
    return False


def _validate_built_xray_json(cfg: dict) -> bool:
    """
    Проверяет собранный JSON-профиль безопасного узла перед реальным прокси-тестом:
    наличие outbound proxy, валидные address/port/id, security=tls или reality, pbk/sni для reality.
    """
    if not isinstance(cfg, dict):
        return False
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    proxy = next((o for o in outbounds if isinstance(o, dict) and o.get("tag") == "proxy"), None)
    if not proxy:
        return False

    proto = proxy.get("protocol")
    settings = proxy.get("settings") or {}
    stream = proxy.get("streamSettings") or {}
    sec = (stream.get("security") or "").strip().lower()
    if sec not in ("tls", "reality"):
        return False

    host = ""
    port = 0
    ident = ""

    if proto in ("vless", "vmess"):
        vnext = settings.get("vnext") or []
        if not vnext or not isinstance(vnext, list):
            return False
        n0 = vnext[0]
        host = str(n0.get("address") or "").strip().lower()
        port = int(n0.get("port") or 0)
        users = n0.get("users") or []
        if not users:
            return False
        ident = str(users[0].get("id") or "").strip()
        if not _is_valid_uuid(ident):
            return False
    elif proto == "trojan":
        servers = settings.get("servers") or []
        if not servers or not isinstance(servers, list):
            return False
        s0 = servers[0]
        host = str(s0.get("address") or "").strip().lower()
        port = int(s0.get("port") or 0)
        ident = str(s0.get("password") or "").strip()
        if len(ident) < 6:
            return False
    else:
        return False

    if not host or host in ("0.0.0.0", "127.0.0.1", "localhost") or not _valid_port(port):
        return False

    if sec == "reality":
        r_cfg = stream.get("realitySettings") or {}
        pbk = str(r_cfg.get("publicKey") or "").strip()
        sni = str(r_cfg.get("serverName") or "").strip()
        if len(pbk) < 20 or not _is_valid_domain(sni) or is_ipv4_literal(sni):
            return False
    elif sec == "tls":
        t_cfg = stream.get("tlsSettings") or {}
        if bool(t_cfg.get("allowInsecure")):
            return False
        sni = str(t_cfg.get("serverName") or "").strip()
        if not _is_valid_domain(sni) or is_ipv4_literal(sni):
            return False

    return True


def security_check_item(
    item: tuple[float, str, str, str, bool, Optional[str]],
    started_at: float,
) -> Optional[tuple[float, str, str, str, bool, Optional[str], dict]]:
    """
    Полная проверка безопасного узла:
    - строгая проверка схемы (tls/reality), id, address, port, pbk/sni;
    - TCP-доступность и отсутствие в чёрном списке / заблокированных странах;
    - сборка исправленного JSON-профиля и его валидация;
    - реальная прокси-проверка через Xray с замером задержки и проверкой внешнего IP.
    """
    spd, c_name, c_code, line, is_w, sni_tag = item
    if not time_left(started_at):
        return None
    if c_code in BLOCKED_COUNTRIES:
        return None
    if not _passes_strict_security_config(line):
        return None

    api_id_port = extract_address_port_id(line)
    if not api_id_port:
        return None
    host, port, _ = api_id_port
    if is_blacklisted(host, port):
        return None

    resolved_ip = resolve_host(host)
    if resolved_ip and is_private_or_loopback_ip(resolved_ip):
        return None

    # Реальная TCP-проверка соединения перед запуском Xray
    if tcp_ping(host, port, timeout_s=min(SECURITY_TIMEOUT, 3.0)) is None:
        return None

    outbound = _line_to_outbound(line)
    if not outbound:
        return None

    preview_remarks = f"{SAFE_BADGE} | {c_name} | {spd:.1f} Mbps | {TAG_HANDLE}"
    full_cfg = build_full_xray_config(
        line=line,
        outbound=outbound,
        remarks=preview_remarks,
        is_white=is_w,
        sni_pool=active_sni_pool,
        strict_tls=True,
    )
    if not _validate_built_xray_json(full_cfg):
        return None

    http_port = get_free_port()
    proc, cfg_path, err_path = _spawn_xray_from_full_config(full_cfg, http_port)
    if not proc:
        return None

    try:
        if not wait_for_port(http_port, proc=proc):
            return None

        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }

        exit_ip = ""
        for ip_url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
            try:
                r_ip = requests.get(ip_url, proxies=http_proxies, timeout=SECURITY_TIMEOUT, verify=False)
                cand = (r_ip.text or "").strip()
                if r_ip.status_code == 200 and is_ipv4_literal(cand):
                    exit_ip = cand
                    break
            except requests.RequestException:
                continue

        if not exit_ip or is_private_or_loopback_ip(exit_ip):
            return None

        _, exit_code = get_country_by_ip_or_host(exit_ip)
        if exit_code in BLOCKED_COUNTRIES:
            return None

        latencies: list[float] = []
        checks = [
            ("https://www.google.com/generate_204", 204, None),
            ("https://cp.cloudflare.com/generate_204", 204, None),
            ("https://cloudflare.com/cdn-cgi/trace", 200, "uag="),
        ]
        hits = 0
        for url, exp_status, marker in checks:
            try:
                if _probe_url(
                    url,
                    SECURITY_TIMEOUT,
                    expected_status=exp_status,
                    body_marker=marker,
                    proxies=http_proxies,
                    latency_out=latencies,
                    verify_ssl=False,
                ):
                    hits += 1
            except requests.RequestException:
                continue

        if hits < 2 or not latencies or max(latencies) > MAX_SAFE_LATENCY_MS:
            return None

        return spd, c_name, c_code, line, is_w, sni_tag, full_cfg
    except Exception:
        return None
    finally:
        _stop_xray(proc, cfg_path, err_path)


def _run_xray_url_checks(
    line: str,
    checks: list[tuple[str, str, Optional[int], Optional[str]]],
    timeout: float,
    min_hits: int,
    started_at: float,
    max_latency_ms: Optional[float] = None,
    require_white_domains: bool = False,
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

    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return False

    try:
        if not wait_for_port(http_port, proc=proc):
            add_to_blacklist_local(host, port)
            return False

        if require_white_domains and not check_white_domains_via_proxy(http_port):
            return False

        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }

        hits = 0
        for _, url, exp_status, marker in checks:
            if not time_left(started_at):
                break
            try:
                latencies: list[float] = []
                if not _probe_url(url, timeout, exp_status, marker, proxies=http_proxies, latency_out=latencies):
                    continue
                if max_latency_ms is not None and latencies and latencies[0] > max_latency_ms:
                    continue
                hits += 1
            except requests.RequestException:
                continue

        if hits < min_hits:
            add_to_blacklist_local(host, port)
            return False
        return True
    except Exception:
        add_to_blacklist_local(host, port)
        return False
    finally:
        _stop_xray(proc, cfg, err_path)


def quick_reachability_check(item: tuple[str, bool]) -> Optional[tuple[str, bool]]:
    line, is_white = item
    original = line.strip()
    hp = extract_host_port(original)
    if not hp:
        return None
    host, port = hp
    if host in ("0.0.0.0", "127.0.0.1", "localhost") or port == 0:
        return None
    if is_blacklisted(host, port):
        return None

    limit_ms = WHITE_MAX_TCP_PING_MS if is_white else MAX_TCP_PING_MS
    ping = tcp_ping(host, port, timeout_s=limit_ms / 1000.0)
    if ping is None or ping > limit_ms:
        add_to_blacklist_local(host, port)
        return None
    return original, is_white


def test_and_measure_config(item: tuple[str, bool], started_at: float) -> Optional[tuple[str, float, bool]]:
    line, is_white = item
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
        log_diag(f"outbound parse/validation failed for {host}:{port}")
        return None

    http_port = get_free_port()
    proc, cfg, err_path = _spawn_xray(outbound, http_port)
    if not proc:
        return None

    try:
        if not wait_for_port(http_port, proc=proc):
            err_snip = _read_err_snippet(err_path)
            log_diag(f"xray port {http_port} not ready for {host}:{port} (rc={proc.poll()}) {err_snip}")
            add_to_blacklist_local(host, port)
            return None

        if is_white and not check_white_domains_via_proxy(http_port):
            log_diag(f"white domains failed for {host}:{port}")
            return None

        http_proxies = {
            "http": f"http://127.0.0.1:{http_port}",
            "https": f"http://127.0.0.1:{http_port}",
        }

        probe_ok = False
        last_exc = ""
        for url in BASE_TEST_URLS:
            try:
                if _probe_url(url, TIMEOUT_PER_URL, proxies=http_proxies):
                    probe_ok = True
                    break
            except requests.RequestException as exc:
                last_exc = f"{type(exc).__name__}: {exc}"
                continue

        if not probe_ok:
            log_diag(f"base probe failed for {host}:{port} -> {last_exc}")
            add_to_blacklist_local(host, port)
            return None

        min_spd = WHITE_MIN_SPEED_MBPS if is_white else MIN_SPEED_MBPS
        speeds: list[float] = []
        for url in SPEEDTEST_URLS:
            if not time_left(started_at):
                break
            try:
                with requests.get(url, proxies=http_proxies, timeout=SPEEDTEST_TIMEOUT, stream=True) as r:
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
                        if min_spd <= mbps <= MAX_SANE_SPEED_MBPS:
                            speeds.append(mbps)
                        else:
                            log_diag(f"speed out of bounds ({mbps:.2f} Mbps) for {host}:{port}")
            except requests.RequestException as exc:
                log_diag(f"speedtest failed for {host}:{port} -> {type(exc).__name__}: {exc}")
                continue

        if not speeds:
            add_to_blacklist_local(host, port)
            return None

        return original, round(statistics.median(speeds), 1), is_white
    except Exception as exc:
        log_diag(f"unexpected error on {host}:{port} -> {type(exc).__name__}: {exc}")
        add_to_blacklist_local(host, port)
        return None
    finally:
        _stop_xray(proc, cfg, err_path)


def pop_apps_check(item: tuple[str, float, bool], started_at: float) -> Optional[tuple[str, float, bool]]:
    line, spd, is_white = item
    if _run_xray_url_checks(
        line=line,
        checks=POP_APP_CHECKS,
        timeout=POP_APP_TIMEOUT,
        min_hits=MIN_POP_APP_HITS,
        started_at=started_at,
        require_white_domains=is_white,
    ):
        return line, spd, is_white
    return None


def tspu_bypass_check_4th_step(
    item: tuple[str, float, bool],
    started_at: float,
) -> Optional[tuple[str, float, bool]]:
    line, spd, is_white = item
    if _run_xray_url_checks(
        line=line,
        checks=TSPU_CHECKS,
        timeout=TSPU_CHECK_TIMEOUT,
        min_hits=MIN_TSPU_HITS,
        started_at=started_at,
        max_latency_ms=MAX_TSPU_LATENCY_MS,
        require_white_domains=is_white,
    ):
        return line, spd, is_white
    return None


def fifth_step_stability_check(
    item: tuple[str, float, bool],
    started_at: float,
) -> Optional[tuple[str, float, bool]]:
    line, spd, is_white = item
    if not _run_xray_url_checks(
        line=line,
        checks=FIFTH_STEP_CHECKS,
        timeout=FIFTH_CHECK_TIMEOUT,
        min_hits=MIN_FIFTH_HITS,
        started_at=started_at,
        max_latency_ms=MAX_PROBE_LATENCY_MS,
        require_white_domains=is_white,
    ):
        return None
    return line, spd, is_white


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
    raw_bytes = b""
    try:
        with _session.get(url, timeout=(4, 10), stream=True) as r:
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


def get_sources() -> list[tuple[str, bool]]:
    resp = _session.get(SOURCES_LIST_URL, timeout=12)
    resp.raise_for_status()
    entries: list[tuple[str, bool]] = []
    is_white_section = False

    for line in resp.text.splitlines():
        raw_line = line.strip()
        if not raw_line:
            continue
        low_line = raw_line.lower()
        if raw_line.startswith("#"):
            if "white list" in low_line or "whitelist" in low_line:
                is_white_section = True
            continue
        for part in raw_line.split():
            if part and not part.startswith("#"):
                entries.append((part.strip(), is_white_section))

    white_cnt = sum(1 for _, w in entries if w)
    log(
        f"Загружено {len(entries)} источников из {SOURCES_LIST_URL} "
        f"(обычных: {len(entries) - white_cnt}, # white list: {white_cnt})"
    )
    return entries


def fetch_all_configs_dedup() -> list[tuple[str, bool]]:
    all_cfgs: list[tuple[str, bool]] = []
    source_list = get_sources()
    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as ex:
        futures = {ex.submit(fetch_configs_from_source, src): (src, is_w) for src, is_w in source_list}
        for future in as_completed(futures):
            src, is_w = futures[future]
            try:
                cfgs = future.result()
            except Exception:
                cfgs = []
            tag_w = " [WHITE]" if is_w else ""
            log(f"{src}{tag_w} -> {len(cfgs)} конфигов")
            for c in cfgs:
                all_cfgs.append((c, is_w))

    log(f"Собрано {len(all_cfgs)} сырых конфигов. Жёстко удаляем дубликаты...")
    unique_by_api_id: dict[tuple[str, int, str], tuple[str, bool]] = {}
    unique_by_key: dict[str, tuple[str, bool]] = {}
    for cfg, is_w in all_cfgs:
        api_id = extract_address_port_id(cfg)
        dkey = dedup_key(cfg)
        if not api_id or not dkey:
            continue
        if api_id in unique_by_api_id:
            prev_cfg, prev_w = unique_by_api_id[api_id]
            if is_w and not prev_w:
                unique_by_api_id[api_id] = (prev_cfg, True)
                if dkey in unique_by_key:
                    unique_by_key[dkey] = (prev_cfg, True)
            continue
        if dkey in unique_by_key:
            prev_cfg, prev_w = unique_by_key[dkey]
            if is_w and not prev_w:
                unique_by_key[dkey] = (prev_cfg, True)
            continue
        unique_by_api_id[api_id] = (cfg, is_w)
        unique_by_key[dkey] = (cfg, is_w)

    configs = list(unique_by_key.values())
    log(f"Уникальных конфигов после очистки дублей (address+port+id): {len(configs)}")
    return configs


def rename_config_with_label(line: str, label: str) -> str:
    cleaned = clean_config_line(line)
    if cleaned.lower().startswith("vmess://"):
        b64 = cleaned[8:]
        b64 += "=" * (-len(b64) % 4)
        try:
            data = json.loads(base64.b64decode(b64).decode("utf-8", errors="ignore"))
            data["ps"] = label
            new_b64 = base64.b64encode(
                json.dumps(data, ensure_ascii=False).encode("utf-8")
            ).decode("utf-8")
            return f"vmess://{new_b64}"
        except Exception:
            pass
    return f"{cleaned}#{urllib.parse.quote(label, safe='')}"


def format_server_label(
    idx: int,
    spd: float,
    country_display: str,
    is_white: bool,
    is_safe: bool = False,
    sni_tag: Optional[str] = None,
) -> str:
    sni_part = f" | SNI: {sni_tag}" if sni_tag else ""
    if is_safe:
        wl_part = f"{MOBILE_WL_FLAG} LTE/5G white list | " if is_white else ""
        return f"{SAFE_BADGE} | {wl_part}{country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"
    if is_white:
        return f"{EU_FLAG} {MOBILE_WL_FLAG} LTE/5G white list | {country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"
    prefix = "⚡ " if idx < 3 else ""
    return f"{prefix}{country_display}{sni_part} | {spd:.1f} Mbps | {TAG_HANDLE}"


def _format_updated_desc(sni_pool: list[str]) -> str:
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    now_msk = now_utc + datetime.timedelta(hours=3)
    time_str = f"{now_msk.strftime('%H:%M')} МСК ({now_utc.strftime('%H:%M')} UTC) {now_msk.strftime('%d.%m.%Y')}"
    sni_list_str = ", ".join(sni_pool) if sni_pool else "gosuslugi.ru, yandex.ru, ozon.ru"
    desc = SUB_DESC.replace("время обновления", time_str).replace("рабочие РФ сайты", sni_list_str)
    if time_str not in desc:
        desc = f"{desc} | {time_str}"
    return desc


def save_happ_country_json(
    located_items: list[tuple[float, str, str, str, bool, Optional[str]]],
    sni_pool: list[str],
    file_path: str = HAPP_JSON_FILE,
) -> tuple[int, int]:
    """
    Сохраняет JSON в виде массива готовых Xray-конфигов (по одному на каждый сервер):
    - для white list серверов используется мобильный LTE/5G профиль (xhttp packet-up);
    - для обычных серверов используется стандартный Xray-шаблон.
    """
    by_country: dict[str, list[tuple[float, str, str, str, bool, Optional[str]]]] = {}
    for spd, country_name, country_code, line, is_w, sni_tag in located_items:
        key = country_name.strip() or "Unknown"
        by_country.setdefault(key, []).append((spd, key, country_code, line, is_w, sni_tag))

    xray_profiles: list[dict] = []
    groups_count = 0

    for country_name in sorted(by_country.keys(), key=lambda s: (-len(by_country[s]), s.lower())):
        items = sorted(by_country[country_name], key=lambda x: x[0], reverse=True)[:MAX_PER_COUNTRY]
        if not items:
            continue
        groups_count += 1
        country_lower = country_name.lower()
        flag = country_code_to_flag(items[0][2])

        for idx, (spd, c_name, c_code, line, is_w, sni_tag) in enumerate(items, 1):
            outbound = _line_to_outbound(line, tag="proxy")
            if not outbound:
                continue
            sni_suffix = f" | SNI: {sni_tag}" if sni_tag else ""
            if is_w:
                node_title = (
                    f"{flag} {MOBILE_WL_FLAG} LTE/5G white list {country_lower} #{idx:02d}"
                    f"{sni_suffix} | {spd:.1f} Mbps | {TAG_HANDLE}"
                )
            else:
                node_title = (
                    f"{flag} {country_lower} #{idx:02d}"
                    f"{sni_suffix} | {spd:.1f} Mbps | {TAG_HANDLE}"
                )
            xray_cfg = build_full_xray_config(
                line=line,
                outbound=outbound,
                remarks=node_title,
                is_white=is_w,
                sni_pool=sni_pool,
                strict_tls=False,
            )
            xray_profiles.append(xray_cfg)

    parent_dir = os.path.dirname(os.path.abspath(file_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(xray_profiles, f, ensure_ascii=False, indent=2)

    return groups_count, len(xray_profiles)


def save_safe_servers_json(
    safe_items: list[tuple[float, str, str, str, bool, Optional[str], dict]],
    file_path: str = SAFE_JSON_FILE,
) -> int:
    """
    Сохраняет проверенные безопасные серверы в виде массива исправленных Xray JSON-профилей
    без дубликатов по связке (address, port, id).
    """
    seen_api_id: set[tuple[str, int, str]] = set()
    safe_profiles: list[dict] = []

    for idx, (spd, c_name, c_code, line, is_w, sni_tag, full_cfg) in enumerate(safe_items, 1):
        api_id = extract_address_port_id(line)
        if not api_id or api_id in seen_api_id:
            continue
        seen_api_id.add(api_id)

        flag = country_code_to_flag(c_code)
        sni_suffix = f" | SNI: {sni_tag}" if sni_tag else ""
        wl_part = f"{MOBILE_WL_FLAG} LTE/5G white list | " if is_w else ""
        remarks = (
            f"{SAFE_BADGE} #{idx:02d} | {wl_part}{flag} {c_name.lower()}"
            f"{sni_suffix} | {spd:.1f} Mbps | {TAG_HANDLE}"
        )
        cfg_copy = copy.deepcopy(full_cfg)
        cfg_copy["remarks"] = remarks
        if _validate_built_xray_json(cfg_copy):
            safe_profiles.append(cfg_copy)

    parent_dir = os.path.dirname(os.path.abspath(file_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(safe_profiles, f, ensure_ascii=False, indent=2)

    return len(safe_profiles)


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


def build_subscription_header(server_count: int, sni_pool: list[str], safe_mode: bool = False) -> list[str]:
    desc_text = _format_updated_desc(sni_pool)
    title_text = f"{SUB_TITLE} SAFE" if safe_mode else SUB_TITLE
    return [
        "#profile-web-page-url: https://github.com/qw1ls/vlessqwils",
        "#support-url: https://t.me/qw1lsVPN",
        "#profile-update-interval: 2",
        f"#profile-title: {title_text}",
        f"#announce: {desc_text} | серверов: {server_count} | {DISCLAIMER_SUFFIX}",
    ]


def main() -> None:
    global active_sni_pool
    started_at = time.monotonic()

    # 1. Сначала чекаем рабочие RU-сайты для SNI
    active_sni_pool = select_working_ru_sni_pool()

    xray_bin = find_xray_binary()
    log(f"Xray бинарник: {xray_bin or 'НЕ НАЙДЕН'}")
    log(
        f"Активный пул SNI: {', '.join(active_sni_pool) if active_sni_pool else 'выключен'}"
    )

    load_blacklist()
    whitelist_domains = load_whitelist_domains()
    log(f"Чёрный список: {len(blacklist_dict)} | Белый список доменов: {len(whitelist_domains)}")

    configs = fetch_all_configs_dedup()
    if MAX_CANDIDATES > 0 and len(configs) > MAX_CANDIDATES:
        random.shuffle(configs)
        configs = configs[:MAX_CANDIDATES]
        log(f"Ограничено до {MAX_CANDIDATES} кандидатов.")
    else:
        random.shuffle(configs)
        log(f"Проверяем все {len(configs)} уникальных конфигов.")

    total = len(configs)
    log(
        f"Шаг 1/5: TCP-пинг ({PING_WORKERS} потоков, лимит {MAX_TCP_PING_MS:.0f} мс, "
        f"white list {WHITE_MAX_TCP_PING_MS:.0f} мс) для {total} конфигов..."
    )

    alive: list[tuple[str, bool]] = []
    with ThreadPoolExecutor(max_workers=PING_WORKERS) as ex:
        futures = {ex.submit(quick_reachability_check, item): item for item in configs}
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
    measured: list[tuple[str, float, bool]] = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(test_and_measure_config, item, started_at): item for item in alive}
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
        log("Рабочих серверов не найдено после шага 2 — оставляем текущие файлы без перезаписи.")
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
    checked_apps: list[tuple[str, float, bool]] = []
    with ThreadPoolExecutor(max_workers=THIRD_CHECK_WORKERS) as ex:
        futures = {ex.submit(pop_apps_check, item, started_at): item for item in measured}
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
        log("Ни один сервер не прошёл шаг 3 — файлы не перезаписаны.")
        return

    if not time_left(started_at):
        log("Лимит времени перед шагом 4.")
        save_blacklist()
        return

    log(
        f"Шаг 4/5: Проверка обхода ТСПУ и блокировок ({len(checked_apps)} конфигов, "
        f"нужно >= {MIN_TSPU_HITS}/{len(TSPU_CHECKS)}, <= {MAX_TSPU_LATENCY_MS:.0f} мс, {FOURTH_CHECK_WORKERS} потоков)..."
    )
    checked_tspu: list[tuple[str, float, bool]] = []
    with ThreadPoolExecutor(max_workers=FOURTH_CHECK_WORKERS) as ex:
        futures = {
            ex.submit(tspu_bypass_check_4th_step, item, started_at): item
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
        log("Ни один сервер не прошёл шаг 4 — файлы не перезаписаны.")
        return

    if not time_left(started_at):
        log("Лимит времени перед шагом 5.")
        save_blacklist()
        return

    log(
        f"Шаг 5/5: Контрольная проверка стабильности и отклика (<= {MAX_PROBE_LATENCY_MS:.0f} мс, "
        f"нужно >= {MIN_FIFTH_HITS}/{len(FIFTH_STEP_CHECKS)}, {len(checked_tspu)} конфигов, {FIFTH_CHECK_WORKERS} потоков)..."
    )
    checked: list[tuple[str, float, bool]] = []
    with ThreadPoolExecutor(max_workers=FIFTH_CHECK_WORKERS) as ex:
        futures = {
            ex.submit(fifth_step_stability_check, item, started_at): item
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
        log("Ни один сервер не прошёл шаг 5 — файлы не перезаписаны.")
        return

    located_base: list[tuple[float, str, str, str, bool]] = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        fut_map = {
            ex.submit(detect_exit_location, line): (line, spd, is_w)
            for line, spd, is_w in checked
            if time_left(started_at)
        }
        for fut in as_completed(fut_map):
            line, spd, is_w = fut_map[fut]
            try:
                country_name, country_code = fut.result()
            except Exception:
                country_name, country_code = "Unknown", ""
            if country_code in BLOCKED_COUNTRIES:
                continue
            c_name = (country_name or "Unknown").strip()
            c_code = (country_code or "").strip().upper()
            located_base.append((spd, c_name, c_code, line, is_w))

    located = expand_reality_with_sni_pool(located_base, active_sni_pool, started_at)
    reality_variants_cnt = sum(1 for item in located if item[5])
    log(f"Доп. вариантов vless+reality с SNI из проверенного пула: {reality_variants_cnt}")

    regular_located = [x for x in located if not x[4]]
    white_located = [x for x in located if x[4]]

    regular_located.sort(key=lambda x: x[0], reverse=True)
    white_located.sort(key=lambda x: x[0], reverse=True)

    final_configs: list[str] = []

    for idx, (spd, c_name, c_code, line, _, sni_tag) in enumerate(regular_located):
        flag = country_code_to_flag(c_code)
        country_display = f"{flag} {c_name}".strip()
        label = format_server_label(idx, spd, country_display, is_white=False, is_safe=False, sni_tag=sni_tag)
        final_configs.append(rename_config_with_label(line, label))

    for spd, c_name, c_code, line, _, sni_tag in white_located:
        flag = country_code_to_flag(c_code)
        country_display = f"{flag} {c_name}".strip()
        label = format_server_label(0, spd, country_display, is_white=True, is_safe=False, sni_tag=sni_tag)
        final_configs.append(rename_config_with_label(line, label))

    if not final_configs:
        log("Ни один сервер не прошёл проверку — файлы не перезаписаны.")
        return

    groups_cnt, nodes_cnt = save_happ_country_json(located, active_sni_pool, HAPP_JSON_FILE)
    log(
        f"Сохранено Happ JSON ({HAPP_JSON_FILE}): групп по странам — {groups_cnt}, "
        f"серверов (до {MAX_PER_COUNTRY} на страну) — {nodes_cnt}"
    )

    headers = build_subscription_header(len(final_configs), active_sni_pool, safe_mode=False)
    plain_text = "\n".join(headers + final_configs) + "\n"
    with open(WORKING_OUTPUT, "w", encoding="utf-8") as f:
        f.write(plain_text)

    upload_to_github_with_retry(plain_text, WORKING_OUTPUT)
    top_item = regular_located[0] if regular_located else white_located[0]
    top_spd = top_item[0]
    top_flag = country_code_to_flag(top_item[2])
    top_country = f"{top_flag} {top_item[1]}".strip()
    log(
        f"Готово! Серверов: {len(final_configs)} (обычных: {len(regular_located)}, "
        f"white list в конце: {len(white_located)}) | Топ-1: {top_country} ({top_spd:.1f} Mbps)"
    )

    # Этап безопасных серверов: строгая валидация tls/reality + id/address/port/pbk/sni +
    # дедупликация address+port+id + сборка исправленного JSON + реальная проверка соединения
    log(
        f"Этап безопасных серверов (исправленный JSON): проверяем {len(located)} узлов "
        f"в {SECURITY_WORKERS} потоках (лимит отклика <= {MAX_SAFE_LATENCY_MS:.0f} мс)..."
    )
    safe_located: list[tuple[float, str, str, str, bool, Optional[str], dict]] = []
    seen_safe_api_id: set[tuple[str, int, str]] = set()
    safe_lock = Lock()

    with ThreadPoolExecutor(max_workers=SECURITY_WORKERS) as ex:
        sec_futures = {ex.submit(security_check_item, item, started_at): item for item in located}
        for fut in as_completed(sec_futures):
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                api_id = extract_address_port_id(res[3])
                if not api_id:
                    continue
                with safe_lock:
                    if api_id in seen_safe_api_id:
                        continue
                    seen_safe_api_id.add(api_id)
                    safe_located.append(res)

    safe_located.sort(key=lambda x: (x[4], -x[0]))
    safe_json_cnt = save_safe_servers_json(safe_located, SAFE_JSON_FILE)
    log(f"Безопасных серверов в исправленном JSON ({SAFE_JSON_FILE}): {safe_json_cnt}")

    safe_regular = sorted([x for x in safe_located if not x[4]], key=lambda x: x[0], reverse=True)
    safe_white = sorted([x for x in safe_located if x[4]], key=lambda x: x[0], reverse=True)

    safe_configs: list[str] = []
    for idx, (spd, c_name, c_code, line, _, sni_tag, _) in enumerate(safe_regular):
        flag = country_code_to_flag(c_code)
        country_display = f"{flag} {c_name}".strip()
        label = format_server_label(idx, spd, country_display, is_white=False, is_safe=True, sni_tag=sni_tag)
        safe_configs.append(rename_config_with_label(line, label))

    for spd, c_name, c_code, line, _, sni_tag, _ in safe_white:
        flag = country_code_to_flag(c_code)
        country_display = f"{flag} {c_name}".strip()
        label = format_server_label(0, spd, country_display, is_white=True, is_safe=True, sni_tag=sni_tag)
        safe_configs.append(rename_config_with_label(line, label))

    if safe_configs:
        safe_headers = build_subscription_header(len(safe_configs), active_sni_pool, safe_mode=True)
        safe_text = "\n".join(safe_headers + safe_configs) + "\n"
        with open(SAFE_OUTPUT, "w", encoding="utf-8") as f:
            f.write(safe_text)
        upload_to_github_with_retry(safe_text, SAFE_OUTPUT)
        log(f"Безопасных серверов сохранено в {SAFE_OUTPUT}: {len(safe_configs)}")
    else:
        log(f"Ни один сервер не прошёл строгую проверку безопасности — {SAFE_OUTPUT} не перезаписан.")


if __name__ == "__main__":
    main()
