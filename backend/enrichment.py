"""
enrichment.py -- answers "where is this IP from?" using a LOCAL database.

Why local: the lookup never leaves your machine. No IP address is ever sent to
a third-party service, which matters for a security tool.

It uses MaxMind's free GeoLite2 files (you download them yourself; the license
does not allow us to ship them):
    GeoLite2-Country.mmdb   -> country
    GeoLite2-ASN.mmdb       -> the network owner, e.g. "AS24940 Hetzner Online GmbH"
Point to them with GEOIP_COUNTRY_DB and GEOIP_ASN_DB. Either one is optional,
and with neither set this module quietly does nothing.
"""
import ipaddress
import os

try:
    import maxminddb
except ImportError:          # the package is optional: no package = no enrichment, no crash
    maxminddb = None

MAX_CACHE = 5000


def _open(path, label):
    if not path:
        return None
    if maxminddb is None:
        print(f"WARNING: {label} is set but the 'maxminddb' package is not installed. Enrichment is off.")
        return None
    if not os.path.exists(path):
        print(f"WARNING: {label} points to {path}, which does not exist. Enrichment for it is off.")
        return None
    return maxminddb.open_database(path)


class GeoIP:
    """Looks up country and network owner. `country` / `asn` can be any object with a .get(ip) method."""

    def __init__(self, country=None, asn=None):
        self.country = country
        self.asn = asn
        self._cache = {}

    @classmethod
    def from_env(cls):
        return cls(country=_open(os.getenv("GEOIP_COUNTRY_DB"), "GEOIP_COUNTRY_DB"),
                   asn=_open(os.getenv("GEOIP_ASN_DB"), "GEOIP_ASN_DB"))

    @property
    def enabled(self):
        return self.country is not None or self.asn is not None

    def lookup(self, ip):
        """
        Returns None (unknown / not enabled) or a small dict such as
          {"country_code": "DE", "country": "Germany", "asn": 24940, "org": "Hetzner Online GmbH"}
          {"scope": "private"}   for addresses that cannot be looked up (192.168.x.x, 127.0.0.1...)
        """
        if not ip or not self.enabled:
            return None
        if ip in self._cache:
            return self._cache[ip]
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None

        info = None
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            info = {"scope": "private"}
        else:
            found = {}
            record = self._get(self.country, ip)
            if record:
                country = record.get("country") or record.get("registered_country") or {}
                if country.get("iso_code"):
                    found["country_code"] = country["iso_code"]
                    found["country"] = (country.get("names") or {}).get("en", country["iso_code"])
            record = self._get(self.asn, ip)
            if record and record.get("autonomous_system_number"):
                found["asn"] = record["autonomous_system_number"]
                found["org"] = record.get("autonomous_system_organization")
            info = found or None

        if len(self._cache) >= MAX_CACHE:
            self._cache.clear()
        self._cache[ip] = info
        return info

    @staticmethod
    def _get(reader, ip):
        if reader is None:
            return None
        try:
            return reader.get(ip)
        except (ValueError, OSError):
            return None


def describe(info):
    """'Germany · AS24940 Hetzner Online GmbH' (or '' when there is nothing to say)."""
    if not info:
        return ""
    if info.get("scope") == "private":
        return "private network"
    parts = []
    if info.get("country"):
        parts.append(info["country"])
    if info.get("asn"):
        parts.append(f"AS{info['asn']}" + (f" {info['org']}" if info.get("org") else ""))
    return " · ".join(parts)


# ---- the shared instance the worker uses (created on first use, so tests can swap it) ----
_geo = None


def lookup(ip):
    global _geo
    if _geo is None:
        _geo = GeoIP.from_env()
    return _geo.lookup(ip)


def use(geo):
    """Replace the shared instance (tests, or to force a re-read of the environment with use(None))."""
    global _geo
    _geo = geo
