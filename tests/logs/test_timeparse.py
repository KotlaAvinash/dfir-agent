from datetime import datetime, timezone

from dfir.logs.timeparse import parse_ts


def test_epoch_magnitudes():
    want = "2021-01-01T00:00:00+00:00"
    for v in ("1609459200", "1609459200000", "1609459200000000", "1609459200000000000"):
        r = parse_ts(v, "epoch_auto")
        assert r.iso_utc == want, v
        assert r.naive is False
    r = parse_ts("1609459200.5", "epoch_auto")
    assert r.iso_utc.startswith("2021-01-01T00:00:00.5")


def test_iso_offset_to_utc():
    r = parse_ts("2021-03-04T10:00:00+02:00", "iso8601")
    assert r.iso_utc == "2021-03-04T08:00:00+00:00"
    assert r.naive is False
    r = parse_ts("2021-03-04T10:00:00Z", "iso8601")
    assert r.iso_utc == "2021-03-04T10:00:00+00:00"


def test_rfc3164_explicit_year_wins():
    r = parse_ts("Mar  4 10:00:01", "rfc3164", year=2019, year_hint=2024)
    assert r.iso_utc == "2019-03-04T10:00:01+00:00"
    assert r.year_inferred is False
    assert r.naive is True


def test_rfc3164_year_inferred_flag_and_rollover():
    # file mtime 2021-01-02: "Dec 31" cannot be in the future, so it is 2020
    hint = datetime(2021, 1, 2, tzinfo=timezone.utc)
    r = parse_ts("Dec 31 23:59:59", "rfc3164", year_hint=hint)
    assert r.year_inferred is True
    assert r.iso_utc == "2020-12-31T23:59:59+00:00"
    r = parse_ts("Jan  1 00:00:01", "rfc3164", year_hint=hint)
    assert r.iso_utc == "2021-01-01T00:00:01+00:00"
    # integer year hint also accepted
    r = parse_ts("Jun  1 00:00:01", "rfc3164", year_hint=2022)
    assert r.iso_utc == "2022-06-01T00:00:01+00:00"


def test_w3c():
    r = parse_ts("2021-03-04 10:11:12", "w3c")
    assert r.iso_utc == "2021-03-04T10:11:12+00:00"
    assert r.naive is True
    r = parse_ts("2021-03-04 10:11:12.250", "w3c")
    assert r.iso_utc.startswith("2021-03-04T10:11:12.25")


def test_strptime_multi_format():
    spec = "strptime:%d/%b/%Y:%H:%M:%S %z|%m/%d/%Y %H:%M:%S"
    r = parse_ts("04/Mar/2021:10:00:00 +0100", spec)
    assert r.iso_utc == "2021-03-04T09:00:00+00:00"
    assert r.naive is False
    r = parse_ts("03/04/2021 10:00:00", spec)
    assert r.iso_utc == "2021-03-04T10:00:00+00:00"
    assert r.naive is True


def test_naive_with_offset():
    r = parse_ts("2021-03-04 10:00:00", "w3c", tz="+05:30")
    assert r.iso_utc == "2021-03-04T04:30:00+00:00"
    assert r.naive is False
    r = parse_ts("2021-03-04 10:00:00", "w3c", tz="UTC")
    assert r.iso_utc == "2021-03-04T10:00:00+00:00"


def test_iana_tz():
    r = parse_ts("2021-03-04 10:00:00", "w3c", tz="Asia/Kolkata")
    assert r.iso_utc == "2021-03-04T04:30:00+00:00"
    r = parse_ts("2021-07-01 12:00:00", "w3c", tz="America/New_York")
    assert r.iso_utc == "2021-07-01T16:00:00+00:00"


def test_unparseable_none():
    for v, spec in (("garbage", "iso8601"), ("", "epoch_auto"), ("abc", "epoch_auto"),
                    ("13/45/2021", "strptime:%m/%d/%Y"), ("xx", "w3c"), ("zzz", "rfc3164")):
        r = parse_ts(v, spec)
        assert r.iso_utc is None
    assert parse_ts("2021-01-01", "nonsense-spec").iso_utc is None
    assert parse_ts("2021-01-01 00:00:00", "w3c", tz="Not/AZone").iso_utc is None
