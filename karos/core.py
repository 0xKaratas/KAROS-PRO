from __future__ import annotations
import json, os, re, socket, ssl, platform, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from ipaddress import ip_address
from typing import Any

VERSION = "3.0.0"
TIMEOUT = 8
USER_AGENT = f"KAROS/{VERSION} (passive-security-audit)"
SECURITY_HEADERS = {
    "strict-transport-security": "HTTPS bağlantılarının güvenli kullanılmasına yardımcı olur.",
    "content-security-policy": "Tarayıcının yükleyebileceği kaynakları sınırlar.",
    "x-content-type-options": "MIME türü tahminini sınırlar.",
    "x-frame-options": "Sayfanın başka sitelerde çerçevelenmesini kısıtlar.",
    "referrer-policy": "Referrer bilgisinin paylaşımını kontrol eder.",
    "permissions-policy": "Tarayıcı özelliklerine erişimi kontrol eder.",
    "cross-origin-opener-policy": "Pencere bağlamları arasındaki izolasyonu güçlendirir.",
    "cross-origin-resource-policy": "Kaynakların başka origin'lerden yüklenmesini sınırlar.",
}

class KarosError(Exception):
    """Kullanıcıya gösterilebilir KAROS hatası."""

def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    if "://" in value:
        value = urllib.parse.urlsplit(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    value = value.rstrip(".")
    if not value or len(value) > 253 or ".." in value:
        raise KarosError("Geçerli bir alan adı girin (ör. example.com).")
    try:
        ascii_domain = value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise KarosError("Alan adı biçimi geçersiz.") from exc
    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
        for x in labels
    ):
        raise KarosError("Alan adı biçimi geçersiz.")
    return ascii_domain

def validate_public_ip(value: str) -> str:
    try:
        parsed = ip_address(value.strip())
    except ValueError as exc:
        raise KarosError("Geçerli bir IP adresi girin.") from exc
    if not parsed.is_global:
        raise KarosError("Bu modül yalnızca genel IP adreslerini kabul eder.")
    return str(parsed)

def _request(url: str, method: str = "GET", limit: int = 1_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT}, method=method)
    try:
        response = urllib.request.urlopen(req, timeout=TIMEOUT)
        return response.status, dict(response.headers.items()), response.read(limit)
    except Exception:
        raise

def dns_lookup(domain: str) -> dict[str, Any]:
    result = {"domain": domain, "addresses": [], "reverse": {}}
    try:
        rows = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
        addresses = sorted({row[4][0] for row in rows})
        result["addresses"] = addresses
        for addr in addresses:
            try:
                result["reverse"][addr] = socket.gethostbyaddr(addr)[0]
            except (socket.herror, socket.gaierror):
                result["reverse"][addr] = None
    except socket.gaierror as exc:
        result["error"] = str(exc)
    return result

def tls_audit(domain: str) -> dict[str, Any]:
    result: dict[str, Any] = {"domain": domain, "port": 443}
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=TIMEOUT) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as conn:
                cert = conn.getpeercert()
                result.update({
                    "verified": True,
                    "tls_version": conn.version(),
                    "cipher": conn.cipher()[0] if conn.cipher() else None,
                    "subject": cert.get("subject", []),
                    "issuer": cert.get("issuer", []),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "subject_alt_names": [v for k, v in cert.get("subjectAltName", []) if k == "DNS"],
                })
    except Exception as exc:
        result.update({"verified": False, "error": str(exc)})
    return result

def http_audit(domain: str) -> dict[str, Any]:
    url = f"https://{domain}/"
    result: dict[str, Any] = {"url": url, "status": None, "headers": {}, "checks": {}}
    try:
        status, raw_headers, _ = _request(url)
        headers = {k.lower(): v for k, v in raw_headers.items()}
        result["status"] = status
        result["headers"] = headers
        for name, explanation in SECURITY_HEADERS.items():
            result["checks"][name] = {
                "present": name in headers,
                "description": explanation,
                "value": headers.get(name),
            }
    except Exception as exc:
        result["error"] = str(exc)
    return result

def robots_check(domain: str) -> dict[str, Any]:
    url = f"https://{domain}/robots.txt"
    result = {"url": url, "available": False, "status": None, "preview": ""}
    try:
        status, headers, body = _request(url, limit=12000)
        result.update({"available": True, "status": status,
                       "content_type": headers.get("Content-Type", ""),
                       "preview": body.decode("utf-8", "replace")[:4000]})
    except Exception as exc:
        result["error"] = str(exc)
    return result

def security_txt_check(domain: str) -> dict[str, Any]:
    url = f"https://{domain}/.well-known/security.txt"
    result = {"url": url, "available": False, "status": None, "preview": ""}
    try:
        status, headers, body = _request(url, limit=12000)
        result.update({"available": True, "status": status,
                       "content_type": headers.get("Content-Type", ""),
                       "preview": body.decode("utf-8", "replace")[:4000]})
    except Exception as exc:
        result["error"] = str(exc)
    return result

def ip_intel(value: str) -> dict[str, Any]:
    ip = validate_public_ip(value)
    url = "https://ipwho.is/" + urllib.parse.quote(ip)
    result: dict[str, Any] = {"query": ip}
    try:
        _, _, body = _request(url, limit=300_000)
        data = json.loads(body.decode("utf-8"))
        if data.get("success") is False:
            raise KarosError(data.get("message", "IP bilgi servisi başarısız."))
        result.update({k: data.get(k) for k in (
            "ip", "type", "continent", "country", "region", "city",
            "latitude", "longitude", "connection", "timezone"
        ) if data.get(k) is not None})
    except Exception as exc:
        result["error"] = str(exc)
    return result

def local_info() -> dict[str, Any]:
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "hostname": socket.gethostname(),
        "generated_utc": datetime.now(timezone.utc).isoformat(),
    }

def audit_domain(domain_input: str, authorized: bool) -> dict[str, Any]:
    if not authorized:
        raise KarosError("Devam etmek için yetki onayı gereklidir.")
    domain = normalize_domain(domain_input)
    return {
        "tool": "KAROS",
        "version": VERSION,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "scope": {"domain": domain, "authorization_confirmed": True},
        "dns": dns_lookup(domain),
        "tls": tls_audit(domain),
        "http": http_audit(domain),
        "robots_txt": robots_check(domain),
        "security_txt": security_txt_check(domain),
    }

def save_report(report: dict[str, Any], destination: str) -> Path:
    path = Path(destination).expanduser()
    if path.suffix.lower() != ".json":
        raise KarosError("Rapor dosyasının uzantısı .json olmalıdır.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return path.resolve()

def load_report(source: str) -> dict[str, Any]:
    path = Path(source).expanduser()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KarosError(f"Rapor okunamadı: {exc}") from exc
    if not isinstance(data, dict) or data.get("tool") != "KAROS":
        raise KarosError("Bu dosya geçerli bir KAROS raporu değil.")
    return data

def summarize(report: dict[str, Any]) -> dict[str, Any]:
    http = report.get("http", {})
    checks = http.get("checks", {})
    missing = [name for name, value in checks.items() if not value.get("present")]
    return {
        "domain": report.get("scope", {}).get("domain", "Bilinmiyor"),
        "resolved_addresses": len(report.get("dns", {}).get("addresses", [])),
        "tls_verified": report.get("tls", {}).get("verified", False),
        "http_status": http.get("status"),
        "missing_security_headers": missing,
        "robots_available": report.get("robots_txt", {}).get("available", False),
        "security_txt_available": report.get("security_txt", {}).get("available", False),
    }
