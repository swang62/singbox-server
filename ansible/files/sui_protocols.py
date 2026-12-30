#!/usr/bin/env python3
"""Reconcile S-UI v1.7.1 inbounds and one bootstrap client from protocols.json."""

import argparse
import base64
import copy
import http.cookiejar
import json
import os
import secrets
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid


BOOTSTRAP_DESC = "singbox-server-bootstrap"
SUPPORTED_TYPES = (
    "vless",
    "vmess",
    "trojan",
    "anytls",
    "hysteria2",
    "snell",
    "shadowsocks",
)
LINK_SCHEMES = {
    "vless": ("vless",),
    "vmess": ("vmess",),
    "trojan": ("trojan",),
    "anytls": ("anytls",),
    "hysteria2": ("hysteria2", "hy2"),
    "shadowsocks": ("ss", "shadowsocks"),
}
INBOUND_GENERATED_FIELDS = ("id", "out_json", "users", "tls")


class ProvisionError(RuntimeError):
    pass


def as_json_object(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_api_base(raw):
    parsed = urllib.parse.urlsplit(raw.rstrip("/"))
    path = parsed.path.rstrip("/")
    if path.endswith("/api"):
        new_path = path
    elif path.endswith("/app"):
        new_path = path + "/api"
    elif not path:
        new_path = "/app/api"
    else:
        new_path = path + "/api"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, new_path, "", ""))


class SuiApi:
    def __init__(self, base_url, host_header, username, password):
        self.base_url = normalize_api_base(base_url)
        self.host_header = host_header
        self.secrets = [username, password]
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def add_secret(self, value):
        if value and value not in self.secrets:
            self.secrets.append(str(value))

    def redact(self, text):
        for secret in self.secrets:
            if secret:
                text = str(text).replace(str(secret), "<redacted>")
        return text

    def _request(self, method, action, params=None, form=None):
        url = self.base_url + "/" + action
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = None
        headers = {
            "Accept": "application/json",
            "Host": self.host_header,
            "X-Requested-With": "XMLHttpRequest",
        }
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(request, timeout=30) as response:
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            if action == "login":
                raise ProvisionError("S-UI login failed: HTTP %s" % exc.code) from None
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise ProvisionError(
                self.redact("S-UI API %s failed: HTTP %s %s" % (action, exc.code, detail))
            ) from None
        except urllib.error.URLError as exc:
            raise ProvisionError(
                "S-UI API unreachable for %s: %s" % (action, type(exc.reason).__name__)
            ) from None
        except OSError as exc:
            raise ProvisionError(
                "S-UI API request failed for %s: %s" % (action, type(exc).__name__)
            ) from None
        try:
            payload = json.loads(body)
        except ValueError:
            raise ProvisionError(
                "S-UI API %s returned a non-JSON response" % action
            ) from None
        if not isinstance(payload, dict) or "success" not in payload:
            raise ProvisionError("S-UI API %s returned an unexpected response" % action)
        if not payload.get("success"):
            if action == "login":
                raise ProvisionError("S-UI login failed")
            message = str(payload.get("msg") or "unknown error")[:300]
            raise ProvisionError(self.redact("S-UI API %s failed: %s" % (action, message)))
        return payload.get("obj")

    def login(self, username, password):
        self._request("POST", "login", form={"user": username, "pass": password})

    def get(self, action, params=None):
        obj = self._request("GET", action, params=params)
        return obj if isinstance(obj, dict) else {}

    def save(self, obj, action, data, init_users=None):
        form = {
            "object": obj,
            "action": action,
            "data": json.dumps(data, separators=(",", ":")),
        }
        if init_users:
            form["initUsers"] = ",".join(str(item) for item in init_users)
        self._request("POST", "save", form=form)


def validate_catalog(catalog):
    if not isinstance(catalog, dict):
        raise ProvisionError("protocols.json must contain an object")
    protocols = catalog.get("protocols")
    if not isinstance(protocols, list) or not protocols:
        raise ProvisionError("protocols.json must list protocols")
    profiles = catalog.get("tls_profiles")
    if not isinstance(profiles, dict):
        raise ProvisionError("protocols.json must define tls_profiles")
    for name, profile in profiles.items():
        if not isinstance(profile, dict):
            raise ProvisionError("tls profile %s must be an object" % name)
        alpn = profile.get("alpn", [])
        if not isinstance(alpn, list) or not all(isinstance(item, str) for item in alpn):
            raise ProvisionError("tls profile %s alpn must be a list of strings" % name)
    certificate = catalog.get("certificate")
    if not isinstance(certificate, dict) or not certificate.get("certificate_path") or not certificate.get("key_path"):
        raise ProvisionError("protocols.json must define certificate_path and key_path")
    seen_names = set()
    seen_tags = set()
    seen_endpoints = set()
    for proto in protocols:
        if not isinstance(proto, dict):
            raise ProvisionError("each protocol must be an object")
        for field in ("name", "type", "tag"):
            if not isinstance(proto.get(field), str) or not proto.get(field):
                raise ProvisionError("protocol %r is missing %s" % (proto.get("name"), field))
        if proto["type"] not in SUPPORTED_TYPES:
            raise ProvisionError("unsupported protocol type: %s" % proto["type"])
        if proto["name"] in seen_names:
            raise ProvisionError("duplicate protocol name: %s" % proto["name"])
        if proto["tag"] in seen_tags:
            raise ProvisionError("duplicate inbound tag: %s" % proto["tag"])
        seen_names.add(proto["name"])
        seen_tags.add(proto["tag"])
        port = proto.get("port")
        if not isinstance(port, int) or isinstance(port, bool) or port < 1 or port > 65535:
            raise ProvisionError("protocol %s has an invalid port" % proto["name"])
        networks = proto.get("networks")
        if not isinstance(networks, list) or not networks or any(net not in ("tcp", "udp") for net in networks):
            raise ProvisionError("protocol %s networks must contain tcp and/or udp" % proto["name"])
        for network in networks:
            endpoint = (port, network)
            if endpoint in seen_endpoints:
                raise ProvisionError("duplicate listener endpoint %s/%s" % (port, network))
            seen_endpoints.add(endpoint)
        profile_name = proto.get("tls_profile")
        if profile_name is not None:
            if profile_name not in profiles:
                raise ProvisionError("protocol %s references unknown tls profile %s" % (proto["name"], profile_name))
        if not isinstance(proto.get("options", {}), dict):
            raise ProvisionError("protocol %s options must be an object" % proto["name"])


def tls_matches(current, desired_server, desired_client):
    current_server = as_json_object(current.get("server"))
    current_client = as_json_object(current.get("client"))
    current_client.pop("certificate_public_key_sha256", None)
    return current_server == desired_server and current_client == desired_client


def reality_options(api, current):
    if current:
        server = as_json_object(current.get("server"))["reality"]
        client = as_json_object(current.get("client"))["reality"]
        private_key = server["private_key"]
        public_key = client["public_key"]
        short_id = client["short_id"]
    else:
        keys = api._request("GET", "keypairs", params={"k": "reality"})
        pair = dict(item.split(": ", 1) for item in keys)
        private_key, public_key = pair["PrivateKey"], pair["PublicKey"]
        short_id = secrets.token_hex(8)
    api.add_secret(private_key)
    return (
        {
            "enabled": True,
            "handshake": {"server": "127.0.0.1", "server_port": 443},
            "private_key": private_key,
            "short_id": [short_id],
        },
        {"enabled": True, "public_key": public_key, "short_id": short_id},
    )


def ensure_tls_profiles(api, catalog, hostname):
    changed = False
    profiles = catalog["tls_profiles"]
    certificate = catalog["certificate"]
    existing = {
        item.get("name"): item
        for item in (api.get("tls").get("tls") or [])
        if isinstance(item, dict) and item.get("name")
    }
    for name, profile in profiles.items():
        desired_server = {
            "enabled": True,
            "server_name": hostname,
            "certificate_path": certificate["certificate_path"],
            "key_path": certificate["key_path"],
        }
        desired_client = {
            "enabled": True,
            "server_name": hostname,
            "insecure": False,
        }
        alpn = profile.get("alpn") or []
        if alpn:
            desired_server["alpn"] = list(alpn)
            desired_client["alpn"] = list(alpn)
        current = existing.get(name)
        if profile.get("reality"):
            desired_server = {"enabled": True, "server_name": hostname, "alpn": alpn}
            desired_client["utls"] = {"enabled": True, "fingerprint": "chrome"}
            desired_server["reality"], desired_client["reality"] = reality_options(api, current)
        if current is None:
            api.save("tls", "new", {
                "name": name,
                "server": desired_server,
                "client": desired_client,
            })
            changed = True
        elif not tls_matches(current, desired_server, desired_client):
            api.save("tls", "edit", {
                "id": current["id"],
                "name": name,
                "server": desired_server,
                "client": desired_client,
            })
            changed = True
    refreshed = api.get("tls").get("tls") or []
    ids = {
        item["name"]: int(item["id"])
        for item in refreshed
        if isinstance(item, dict) and item.get("name") in profiles
    }
    missing = [name for name in profiles if name not in ids]
    if missing:
        raise ProvisionError("TLS profiles missing after save: %s" % ", ".join(missing))
    return ids, changed


def shadowsocks_key_size(method):
    if not isinstance(method, str) or not method.startswith("2022-blake3-"):
        return None
    if method == "2022-blake3-aes-128-gcm":
        return 16
    return 32


def valid_shadowsocks_key(method, value):
    if not isinstance(value, str) or not value:
        return False
    size = shadowsocks_key_size(method)
    if size is None:
        return True
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception:
        return False
    return len(decoded) == size


def new_shadowsocks_key(method):
    size = shadowsocks_key_size(method) or 32
    return base64.b64encode(secrets.token_bytes(size)).decode("ascii")


def build_desired_inbound(proto, hostname, tls_ids, current):
    port = proto["port"]
    desired = {
        "type": proto["type"],
        "tag": proto["tag"],
        "enable": True,
        "listen": "::",
        "listen_port": port,
        "addrs": [{"server": hostname, "server_port": port}],
    }
    profile = proto.get("tls_profile")
    if profile:
        desired["tls_id"] = tls_ids[profile]
    desired.update(copy.deepcopy(proto.get("options") or {}))
    if proto["type"] == "snell":
        psk = current.get("psk") if current else None
        if not isinstance(psk, str) or not (12 <= len(psk.encode("utf-8")) <= 255):
            psk = secrets.token_hex(16)
        desired["psk"] = psk
    elif proto["type"] == "shadowsocks":
        method = desired.get("method")
        if not isinstance(method, str) or not method:
            raise ProvisionError("shadowsocks protocol requires options.method")
        password = current.get("password") if current else None
        if not valid_shadowsocks_key(method, password):
            password = new_shadowsocks_key(method)
        desired["password"] = password
    return desired


def ensure_inbounds(api, catalog, hostname, tls_ids, client_id):
    changed = False
    protocols = catalog["protocols"]
    managed_tags = {proto["tag"] for proto in protocols}
    summaries = api.get("inbounds").get("inbounds") or []
    current_by_tag = {}
    for summary in summaries:
        tag = summary["tag"]
        if tag not in managed_tags:
            continue
        if tag in current_by_tag or summary["type"] != tag:
            raise ProvisionError("Inbound tag conflict: %s" % tag)
        current = (api.get("inbounds", {"id": summary["id"]}).get("inbounds") or [])
        if current:
            current_by_tag[tag] = current[0]
    for proto in protocols:
        current = current_by_tag.get(proto["tag"])
        desired = build_desired_inbound(proto, hostname, tls_ids, current)
        if current is None:
            api.save("inbounds", "new", desired, init_users=[client_id])
            changed = True
            continue
        comparable = {
            key: value
            for key, value in current.items()
            if key not in INBOUND_GENERATED_FIELDS
        }
        if comparable.get("tls_id") == 0 and "tls_id" not in desired:
            comparable.pop("tls_id")
        if comparable != desired:
            payload = copy.deepcopy(desired)
            payload["id"] = int(current["id"])
            api.save("inbounds", "edit", payload)
            changed = True
    refreshed = api.get("inbounds").get("inbounds") or []
    ids = {
        item["tag"]: int(item["id"])
        for item in refreshed
        if isinstance(item, dict) and item.get("tag") in managed_tags
    }
    missing = sorted(managed_tags - set(ids))
    if missing:
        raise ProvisionError("managed inbounds missing after save: %s" % ", ".join(missing))
    return [ids[proto["tag"]] for proto in protocols], changed


def client_config_key(proto):
    if proto["type"] == "shadowsocks":
        method = (proto.get("options") or {}).get("method") or ""
        return "shadowsocks16" if method == "2022-blake3-aes-128-gcm" else "shadowsocks"
    return proto["type"]


def new_credential_entry(proto, client_name):
    protocol_type = proto["type"]
    if protocol_type == "vless":
        return {"name": client_name, "uuid": str(uuid.uuid4()), "flow": "xtls-rprx-vision"}
    if protocol_type == "vmess":
        return {"name": client_name, "uuid": str(uuid.uuid4()), "alterId": 0}
    if protocol_type in ("trojan", "anytls", "hysteria2"):
        return {"name": client_name, "password": secrets.token_urlsafe(24)}
    if protocol_type == "snell":
        return {"name": client_name, "userkey": secrets.token_hex(16)}
    if protocol_type == "shadowsocks":
        method = (proto.get("options") or {}).get("method")
        return {"name": client_name, "password": new_shadowsocks_key(method)}
    raise ProvisionError("unsupported protocol type: %s" % protocol_type)


def ensure_client_config(config, protocols, client_name):
    updated = copy.deepcopy(config) if isinstance(config, dict) else {}
    for proto in protocols:
        key = client_config_key(proto)
        entry = updated.get(key)
        if not isinstance(entry, dict):
            updated[key] = new_credential_entry(proto, client_name)
            continue
        template = new_credential_entry(proto, client_name)
        for field, value in template.items():
            if field in ("name", "flow") or field not in entry or entry[field] in (None, ""):
                entry[field] = value
        if proto["type"] == "shadowsocks":
            method = (proto.get("options") or {}).get("method")
            if not valid_shadowsocks_key(method, entry.get("password")):
                entry["password"] = new_shadowsocks_key(method)
    return updated


def load_client_summaries(api):
    return [
        item
        for item in (api.get("clients").get("clients") or [])
        if isinstance(item, dict) and item.get("name")
    ]


def load_client_full(api, client_id):
    clients = api.get("clients", {"id": client_id}).get("clients") or []
    if not clients or not isinstance(clients[0], dict):
        raise ProvisionError("bootstrap client could not be read")
    return clients[0]


def client_name_from_url_file(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read().strip()
    except OSError:
        return None
    if not text:
        return None
    path_part = urllib.parse.urlsplit(text).path.rstrip("/")
    segment = path_part.rsplit("/", 1)[-1]
    return urllib.parse.unquote(segment) or None


def find_bootstrap_client(api, subscription_file):
    summaries = load_client_summaries(api)
    by_name = {item["name"]: item for item in summaries}
    saved_name = client_name_from_url_file(subscription_file)
    if saved_name and saved_name in by_name:
        return by_name[saved_name]
    marked = [item for item in summaries if item.get("desc") == BOOTSTRAP_DESC]
    if marked:
        marked.sort(key=lambda item: as_int(item.get("id")) or 0)
        return marked[0]
    return None


def normalize_client_payload(full):
    payload = copy.deepcopy(full)
    payload["config"] = as_json_object(payload.get("config"))
    if not isinstance(payload.get("inbounds"), list):
        payload["inbounds"] = []
    if payload.get("links") is None:
        payload["links"] = []
    if not isinstance(payload.get("links"), list):
        payload["links"] = []
    return payload


def ensure_bootstrap_client(api, catalog, subscription_file):
    protocols = catalog["protocols"]
    chosen = find_bootstrap_client(api, subscription_file)
    name = "default"
    if any(item["name"] == name and (not chosen or item["id"] != chosen["id"])
           for item in load_client_summaries(api)):
        raise ProvisionError("Another client already owns the default name")
    if chosen is None:
        config = ensure_client_config({}, protocols, name)
        api.save("clients", "new", {
            "enable": True,
            "name": name,
            "config": config,
            "inbounds": [],
            "links": [],
            "volume": 0,
            "expiry": 0,
            "desc": BOOTSTRAP_DESC,
            "group": "",
            "remark": "",
        })
        summary = next(
            (item for item in load_client_summaries(api) if item.get("name") == name),
            None,
        )
        if summary is None:
            raise ProvisionError("bootstrap client missing after save")
        api.add_secret(name)
        return int(summary["id"]), name, True

    full = normalize_client_payload(load_client_full(api, chosen["id"]))
    api.add_secret(full["name"])
    existing_config = as_json_object(full.get("config"))
    config = ensure_client_config(existing_config, protocols, name)
    changed = False
    payload = copy.deepcopy(full)
    payload["name"] = name
    payload["config"] = config
    payload["enable"] = True
    payload["desc"] = BOOTSTRAP_DESC
    if (
        full["name"] != name
        or existing_config != config
        or full.get("enable") is not True
        or full.get("desc") != BOOTSTRAP_DESC
    ):
        api.save("clients", "edit", payload)
        changed = True
    return int(full["id"]), name, changed


def reconcile_client_inbounds(api, client_id, managed_inbound_ids):
    full = normalize_client_payload(load_client_full(api, client_id))
    existing = [as_int(item) for item in full.get("inbounds") or []]
    existing_ints = [item for item in existing if item is not None]
    desired = sorted(set(existing_ints) | set(int(item) for item in managed_inbound_ids))
    if existing == desired:
        return False
    payload = copy.deepcopy(full)
    payload["inbounds"] = desired
    api.save("clients", "edit", payload)
    return True


def local_subscription_base(settings, client_name, subscription_host=None):
    sub_path = settings.get("subPath") or "/sub/"
    if not sub_path.startswith("/"):
        sub_path = "/" + sub_path
    if not sub_path.endswith("/"):
        sub_path += "/"
    sub_port = as_int(settings.get("subPort")) or 2096
    use_tls = bool(settings.get("subCertFile")) and bool(settings.get("subKeyFile"))
    scheme = "https" if use_tls else "http"
    host_header = subscription_host or settings.get("subDomain") or None
    base = "%s://127.0.0.1:%d%s%s" % (
        scheme,
        sub_port,
        sub_path,
        urllib.parse.quote(client_name),
    )
    return base, host_header, use_tls, sub_port


def fetch_local_subscription(url, host_header, use_tls, sub_port):
    handlers = [urllib.request.ProxyHandler({})]
    if use_tls:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    headers = {"User-Agent": "curl/8.0"}
    if host_header:
        headers["Host"] = host_header
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=30) as response:
            if response.status != 200:
                raise ProvisionError("local subscription check returned HTTP %s" % response.status)
            return response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raise ProvisionError("local subscription check failed: HTTP %s" % exc.code) from None
    except urllib.error.URLError as exc:
        raise ProvisionError(
            "local subscription server on port %d is unreachable: %s"
            % (sub_port, type(exc.reason).__name__)
        ) from None
    except OSError as exc:
        raise ProvisionError(
            "local subscription check failed: %s" % type(exc).__name__
        ) from None


def decode_link_subscription(body, settings):
    encoded = str(settings.get("subEncode", "true")).lower() == "true"
    if not encoded:
        return body
    compact = "".join(body.split())
    try:
        padded = compact + "=" * (-len(compact) % 4)
        return base64.b64decode(padded).decode("utf-8", "replace")
    except Exception:
        return body


def verify_subscriptions(api, settings, client_name, hostname, catalog, subscription_host=None):
    base, host_header, use_tls, sub_port = local_subscription_base(
        settings, client_name, subscription_host
    )
    json_body = fetch_local_subscription(
        base + "?format=json", host_header, use_tls, sub_port
    )
    try:
        payload = json.loads(json_body)
    except ValueError:
        raise ProvisionError("subscription JSON is not valid JSON") from None
    outbounds = payload.get("outbounds") if isinstance(payload, dict) else None
    if not isinstance(outbounds, list):
        raise ProvisionError("subscription JSON has no outbounds list")
    expected_types = {proto["type"] for proto in catalog["protocols"]}
    by_type = {}
    for outbound in outbounds:
        if isinstance(outbound, dict) and outbound.get("type") in expected_types:
            by_type.setdefault(outbound["type"], []).append(outbound)
    missing = []
    for proto in catalog["protocols"]:
        matches = by_type.get(proto["type"]) or []
        if proto["type"] == "vless" and not any(
            not item.get("transport")
            and item.get("flow") == "xtls-rprx-vision"
            and item.get("tls", {}).get("server_name") == hostname
            and item.get("tls", {}).get("reality", {}).get("public_key")
            for item in matches
        ):
            raise ProvisionError("VLESS subscription must use TCP with REALITY")
        if not matches:
            missing.append(proto["name"])
            continue
        if not any(
            outbound.get("server") == hostname
            and as_int(outbound.get("server_port")) == proto["port"]
            for outbound in matches
        ):
            raise ProvisionError(
                "subscription JSON entry for %s does not point to %s:%s"
                % (proto["name"], hostname, proto["port"])
            )
    if missing:
        raise ProvisionError(
            "subscription JSON is missing protocols: %s" % ", ".join(missing)
        )

    link_body = fetch_local_subscription(base, host_header, use_tls, sub_port)
    link_text = decode_link_subscription(link_body, settings)
    schemes = set()
    for line in link_text.splitlines():
        line = line.strip()
        if "://" in line:
            schemes.add(line.split("://", 1)[0].lower())
    link_protocols = []
    missing_links = []
    for proto in catalog["protocols"]:
        if proto["type"] == "snell":
            continue
        candidates = LINK_SCHEMES.get(proto["type"], ())
        if any(scheme in schemes for scheme in candidates):
            link_protocols.append(proto["type"])
        else:
            missing_links.append(proto["name"])
    if missing_links:
        raise ProvisionError(
            "subscription link list is missing protocols: %s" % ", ".join(missing_links)
        )
    return {
        "json_protocols": [proto["type"] for proto in catalog["protocols"]],
        "link_protocols": link_protocols,
        "link_unsupported": ["snell"],
    }


def ensure_core_settings(api):
    config = api.get("config")["config"]
    desired = copy.deepcopy(config)
    desired["log"] = {"level": "info", "timestamp": True, "disabled": False}
    desired["ntp"] = {"enabled": True, "server": "time.apple.com", "server_port": 123, "interval": "30m"}
    sets = desired.setdefault("route", {}).setdefault("rule_set", [])
    for kind in ("geoip", "geosite"):
        tag = f"{kind}-cn"
        source = {
            "type": "remote", "tag": tag, "format": "binary",
            "url": f"https://raw.githubusercontent.com/SagerNet/sing-{kind}/rule-set/{tag}.srs",
            "update_interval": "24h",
        }
        existing = next((item for item in sets if item["tag"] == tag), None)
        if existing is None:
            sets.append(source)
        else:
            existing.update(source)
    if config == desired:
        return False
    api.save("config", "edit", desired)
    return True


def ensure_china_blocks(api):
    rules = api.get("rules")["rules"]
    if not any(item["enable"] and item["rule"].get("action") == "resolve" for item in rules):
        raise ProvisionError("China IP filtering requires the server Resolve rule")
    changed = False
    for name, match in (
        ("Block .cn", {"domain_suffix": [".cn"]}),
        ("Block GeoSite CN", {"rule_set": ["geosite-cn"]}),
        ("Block GeoIP CN", {"rule_set": ["geoip-cn"]}),
    ):
        current = next((item for item in rules if item["name"] == name), None)
        desired = {"name": name, "enable": True, "rule": {**match, "action": "reject"}}
        if current is None:
            api.save("rules", "new", desired)
        elif not current["enable"] or current["rule"] != desired["rule"]:
            api.save("rules", "edit", {**current, **desired})
        else:
            continue
        changed = True
    return changed


def ensure_panel_settings(api, base_url):
    with open(os.path.join(os.path.dirname(__file__), "clash.yaml"), encoding="utf-8") as template:
        clash_template = template.read().rstrip("\n")
    desired = {
        "subClashExt": clash_template,
        "subURI": base_url.rstrip("/") + "/",
        "timeLocation": os.environ["SUI_TIMEZONE"],
    }
    settings = api.get("settings")
    updates = {key: value for key, value in desired.items() if settings.get(key) != value}
    if not updates:
        return settings, False
    api.save("settings", "set", updates)
    settings = api.get("settings")
    if any(settings.get(key) != value for key, value in desired.items()):
        raise ProvisionError("S-UI did not retain the panel settings")
    return settings, True


def write_subscription_file(path, content):
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    try:
        with open(path, "r", encoding="utf-8") as handle:
            if handle.read() == content:
                return False
    except OSError:
        pass
    fd, temporary_path = tempfile.mkstemp(prefix=".subscription-", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(temporary_path, path)
    except Exception:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--api-url", default="http://127.0.0.1:2095/app/api")
    parser.add_argument("--api-host", default="")
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--subscription-host", default="")
    parser.add_argument("--subscription-base-url", default=os.getenv("SUI_SUBSCRIPTION_BASE"))
    parser.add_argument(
        "--subscription-file",
        default="/root/.config/singbox-server/subscription-url",
    )
    args = parser.parse_args()

    username = os.environ.get("SUI_USERNAME", "")
    password = os.environ.get("SUI_PASSWORD", "")
    if not username or not password:
        raise ProvisionError("SUI_USERNAME and SUI_PASSWORD must be set")

    try:
        with open(args.config, "r", encoding="utf-8") as handle:
            catalog = json.load(handle)
    except (OSError, ValueError) as exc:
        raise ProvisionError("unable to read protocols.json: %s" % type(exc).__name__) from None
    validate_catalog(catalog)

    api = SuiApi(
        args.api_url,
        args.api_host or args.hostname,
        username,
        password,
    )
    api.login(username, password)

    if not args.subscription_base_url or args.subscription_base_url.rstrip("/") == f"https://{args.hostname}/sub":
        raise ProvisionError("A private subscription prefix is required")
    changed = ensure_core_settings(api)
    changed = ensure_china_blocks(api) or changed
    client_id, client_name, client_changed = ensure_bootstrap_client(
        api, catalog, args.subscription_file
    )
    changed = changed or client_changed

    tls_ids, tls_changed = ensure_tls_profiles(api, catalog, args.hostname)
    changed = changed or tls_changed

    inbound_ids, inbounds_changed = ensure_inbounds(
        api, catalog, args.hostname, tls_ids, client_id
    )
    changed = changed or inbounds_changed

    if reconcile_client_inbounds(api, client_id, inbound_ids):
        changed = True

    settings, settings_changed = ensure_panel_settings(
        api, args.subscription_base_url
    )
    changed = changed or settings_changed
    verified = verify_subscriptions(
        api,
        settings,
        client_name,
        args.hostname,
        catalog,
        args.subscription_host or args.hostname,
    )
    subscription_url = settings["subURI"] + urllib.parse.quote(client_name, safe="")
    if write_subscription_file(args.subscription_file, subscription_url + "\n"):
        changed = True

    summary = {
        "changed": changed,
        "hostname": args.hostname,
        "protocols": [
            {
                "name": proto["name"],
                "type": proto["type"],
                "tag": proto["tag"],
                "port": proto["port"],
                "networks": proto["networks"],
            }
            for proto in catalog["protocols"]
        ],
        "tls_profiles": sorted(catalog["tls_profiles"].keys()),
        "subscription_file": args.subscription_file,
        "verified": verified,
    }
    print(json.dumps(summary, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except ProvisionError as exc:
        print("sui_protocols: %s" % exc, file=sys.stderr)
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001
        print("sui_protocols: unexpected %s" % type(exc).__name__, file=sys.stderr)
        sys.exit(1)
