"""IP enrichment: country and network owner from a local database."""
from datetime import datetime, timedelta, timezone

import pytest

import enrichment
import incidents
from database import SessionLocal, engine, Base
from enrichment import GeoIP, describe
from models import Anomaly, Incident


class FakeReader:
    """Stands in for a GeoLite2 file: anything with .get(ip) works."""

    def __init__(self, table):
        self.table, self.calls = table, 0

    def get(self, ip):
        self.calls += 1
        if isinstance(self.table, Exception):
            raise self.table
        return self.table.get(ip)


COUNTRY = FakeReader({"83.1.2.3": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}}})
ASN = FakeReader({"83.1.2.3": {"autonomous_system_number": 24940, "autonomous_system_organization": "Hetzner Online GmbH"}})


def test_lookup_returns_country_and_network_owner():
    assert GeoIP(COUNTRY, ASN).lookup("83.1.2.3") == {
        "country_code": "DE", "country": "Germany", "asn": 24940, "org": "Hetzner Online GmbH"}


def test_either_database_alone_is_enough():
    assert GeoIP(country=COUNTRY).lookup("83.1.2.3") == {"country_code": "DE", "country": "Germany"}
    assert GeoIP(asn=ASN).lookup("83.1.2.3") == {"asn": 24940, "org": "Hetzner Online GmbH"}


def test_private_addresses_are_labelled_not_looked_up():
    reader = FakeReader({})
    geo = GeoIP(country=reader)
    for ip in ("192.168.1.5", "10.0.0.1", "127.0.0.1", "169.254.1.1"):
        assert geo.lookup(ip) == {"scope": "private"}
    assert reader.calls == 0


def test_unknown_or_invalid_addresses_give_none():
    geo = GeoIP(COUNTRY, ASN)
    assert geo.lookup("8.8.4.4") is None and geo.lookup("not-an-ip") is None and geo.lookup("") is None


def test_with_no_databases_it_is_off_and_harmless():
    geo = GeoIP()
    assert geo.enabled is False and geo.lookup("83.1.2.3") is None


def test_a_broken_reader_never_crashes_the_pipeline():
    assert GeoIP(country=FakeReader(ValueError("bad"))).lookup("83.1.2.3") is None


def test_results_are_cached():
    reader = FakeReader({"83.1.2.3": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}}})
    geo = GeoIP(country=reader)
    geo.lookup("83.1.2.3")
    geo.lookup("83.1.2.3")
    assert reader.calls == 1


def test_describe():
    assert describe({"country": "Germany", "asn": 24940, "org": "Hetzner Online GmbH"}) == "Germany · AS24940 Hetzner Online GmbH"
    assert describe({"country": "Germany"}) == "Germany"
    assert describe({"asn": 1}) == "AS1"
    assert describe({"scope": "private"}) == "private network"
    assert describe(None) == ""


def test_missing_database_file_warns_and_stays_off(monkeypatch, capsys):
    monkeypatch.setenv("GEOIP_COUNTRY_DB", "/nope/GeoLite2-Country.mmdb")
    monkeypatch.delenv("GEOIP_ASN_DB", raising=False)
    geo = GeoIP.from_env()
    assert geo.enabled is False
    assert "does not exist" in capsys.readouterr().out


def test_reads_a_real_mmdb_file_in_the_geolite2_layout(tmp_path, monkeypatch):
    """Builds genuine .mmdb files (same record layout as MaxMind's) and reads them with the real library."""
    mmdb_writer = pytest.importorskip("mmdb_writer")
    from netaddr import IPSet
    pytest.importorskip("maxminddb")

    def build(path, record, db_type):
        writer = mmdb_writer.MMDBWriter(ip_version=6, database_type=db_type, languages=["en"],
                                        description={"en": "test"}, ipv4_compatible=True)
        writer.insert_network(IPSet(["8.8.8.0/24"]), record)
        writer.to_db_file(str(path))

    build(tmp_path / "c.mmdb", {"country": {"iso_code": "US", "names": {"en": "United States"}}}, "GeoLite2-Country")
    build(tmp_path / "a.mmdb", {"autonomous_system_number": 15169, "autonomous_system_organization": "GOOGLE"}, "GeoLite2-ASN")
    monkeypatch.setenv("GEOIP_COUNTRY_DB", str(tmp_path / "c.mmdb"))
    monkeypatch.setenv("GEOIP_ASN_DB", str(tmp_path / "a.mmdb"))
    geo = GeoIP.from_env()
    assert geo.enabled
    assert geo.lookup("8.8.8.8") == {"country_code": "US", "country": "United States", "asn": 15169, "org": "GOOGLE"}
    assert geo.lookup("9.9.9.9") is None


# --------------------------------------------------- it reaches the incident

@pytest.fixture
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    session = SessionLocal()
    yield session
    session.close()
    enrichment.use(None)


def test_incident_gets_enrichment_for_its_ip(db):
    enrichment.use(GeoIP(COUNTRY, ASN))
    alert = {"log_id": None, "source_ip": "83.1.2.3", "reason": "r", "score": 50, "severity": "medium",
             "source": "rule:spray", "timestamp": datetime.now(timezone.utc) - timedelta(minutes=1),
             "details": {"distinct_usernames": 6}}
    incident = incidents.assign(db, alert)
    alert["incident_id"], alert["status"] = incident.id, incident.status
    db.bulk_insert_mappings(Anomaly, [alert])
    incidents.refresh(db, incident.id)
    db.commit()
    assert db.get(Incident, incident.id).enrichment["country"] == "Germany"


def test_incident_enrichment_is_none_when_off(db):
    enrichment.use(GeoIP())
    alert = {"log_id": None, "source_ip": "83.1.2.3", "reason": "r", "score": 50, "severity": "medium",
             "source": "rule:spray", "timestamp": datetime.now(timezone.utc), "details": {}}
    incident = incidents.assign(db, alert)
    alert["incident_id"], alert["status"] = incident.id, incident.status
    db.bulk_insert_mappings(Anomaly, [alert])
    incidents.refresh(db, incident.id)
    db.commit()
    assert db.get(Incident, incident.id).enrichment is None
