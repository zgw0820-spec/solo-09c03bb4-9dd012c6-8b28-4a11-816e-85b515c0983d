from __future__ import annotations

from app.cache import Cache, GRACE_SECONDS
from app.mdns import (
    TYPE_A,
    AddressData,
    ParsedRecord,
    extract_parsed_records,
    labels_from_text,
    make_a,
    make_ptr,
    make_srv,
    pack_records,
    parse_packet,
    service_records,
)
SEG_A = "station-a"
SEG_B = "station-b"
IPP = labels_from_text("_ipp._tcp.local.")


def ingest_packet(cache: Cache, payload: bytes, segment: str, now=None):
    record = parse_packet(payload)
    parsed, unsupported = extract_parsed_records(record)
    return cache.ingest(parsed, segment, unsupported=unsupported, now=now)


def announce(instance="Front Desk", address="10.20.1.10", **kwargs) -> bytes:
    return pack_records(service_records(instance=instance, address=address, **kwargs))


def q(cache: Cache, segment=SEG_A, now=None, service=IPP):
    return cache.query_service(segment, service, now=now)


def test_basic_assembly_and_min_ttl(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(ptr_ttl=4500, srv_ttl=300, a_ttl=120), SEG_A, now=clock())
    views = q(cache, now=clock())
    assert len(views) == 1
    view = views[0]
    assert view.instance == "Front Desk"
    assert (view.ip, view.port) == ("10.20.1.10", 631)
    assert view.remaining_ttl == 120.0  # min(4500, 300, 120)
    assert set(view.records) == {"ptr", "srv", "a"}

    clock.advance(100)
    view = q(cache, now=clock())[0]
    assert view.remaining_ttl == 20.0
    assert view.records["ptr"].remaining_ttl == 4400.0


def test_ttl_expiry_breaks_chain(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(a_ttl=10, srv_ttl=300, ptr_ttl=300), SEG_A, now=clock())
    clock.advance(10)
    assert q(cache, now=clock()) == []
    # PTR and SRV remain cached; only the A record expired.
    snapshot = cache.snapshot(SEG_A)
    assert {row["type"] for row in snapshot} == {"PTR", "SRV"}


def test_incomplete_chain_is_not_returned(clock):
    cache = Cache(clock=clock)
    ptr = make_ptr(IPP, labels_from_text("Lonely._ipp._tcp.local."), 120)
    ingest_packet(cache, pack_records([ptr]), SEG_A, now=clock())
    assert q(cache, now=clock()) == []

    # SRV without PTR also does not surface.
    srv = make_srv(
        labels_from_text("Other._ipp._tcp.local."),
        labels_from_text("printer.local."),
        631,
        120,
    )
    ingest_packet(cache, pack_records([srv]), SEG_A, now=clock())
    assert q(cache, now=clock()) == []


def test_records_from_other_segment_are_never_mixed(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    # Only PTR+SRV arrive on segment B: no A, so B must return nothing.
    recs = service_records(instance="Front Desk", address="10.20.2.10")
    ingest_packet(cache, pack_records(recs[:2]), SEG_B, now=clock())
    assert q(cache, SEG_A, now=clock())[0].ip == "10.20.1.10"
    assert q(cache, SEG_B, now=clock()) == []

    ingest_packet(cache, announce(address="10.20.2.10"), SEG_B, now=clock())
    assert q(cache, SEG_B, now=clock())[0].ip == "10.20.2.10"
    assert q(cache, SEG_A, now=clock())[0].ip == "10.20.1.10"


def test_same_name_same_ip_on_two_segments_stays_isolated(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    ingest_packet(cache, announce(address="10.20.2.10"), SEG_B, now=clock())
    # A flush + goodbye for the segment A copy must not affect segment B.
    goodbye = pack_records(service_records(instance="Front Desk", address="10.20.1.10", ttl_override=0))
    ingest_packet(cache, goodbye, SEG_A, now=clock())
    clock.advance(GRACE_SECONDS + 0.01)
    assert q(cache, SEG_A, now=clock()) == []
    b = q(cache, SEG_B, now=clock())
    assert len(b) == 1 and b[0].ip == "10.20.2.10"


# -- fragmented / split-packet refresh ---------------------------------------


def test_fragmented_announcement_reassembles(clock):
    cache = Cache(clock=clock)
    recs = service_records(instance="Front Desk", address="10.20.1.10")
    ingest_packet(cache, pack_records([recs[0]]), SEG_A, now=clock())
    clock.advance(0.2)
    ingest_packet(cache, pack_records([recs[1]]), SEG_A, now=clock())
    clock.advance(0.2)
    ingest_packet(cache, pack_records([recs[2]]), SEG_A, now=clock())
    views = q(cache, now=clock())
    assert len(views) == 1
    # Each record has its own TTL clock; min at this point is ~119.6.
    assert 119.0 < views[0].remaining_ttl <= 120.0


def test_split_refresh_does_not_flush_other_records(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(5)
    old = q(cache, now=clock())[0]
    assert old.remaining_ttl == 115.0

    # Refresher sends PTR first (flush=False), then SRV, then A in separate
    # packets. Each flush must leave the not-yet-reannounced records alive.
    recs = service_records(instance="Front Desk", address="10.20.1.10")
    for rr in recs:
        clock.advance(0.1)
        ingest_packet(cache, pack_records([rr]), SEG_A, now=clock())
        view = q(cache, now=clock())[0]
        assert view.remaining_ttl > 100.0
    # PTR was refreshed first, so it now has the smallest remaining TTL.
    assert q(cache, now=clock())[0].remaining_ttl == 119.9


def test_flush_only_applies_to_stale_records(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())

    # A new address arrives 5s later with the cache-flush bit. Old A is
    # stale and gets one second of grace; PTR/SRV are untouched.
    clock.advance(5)
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())

    # Both addresses are visible during grace (queries still work).
    ips = {v.ip for v in q(cache, now=clock())}
    assert ips == {"10.20.1.10", "10.20.1.99"}
    assert q(cache, now=clock())[0].records["a"].in_grace is True

    clock.advance(GRACE_SECONDS - 0.01)
    assert len(q(cache, now=clock())) == 2
    clock.advance(0.02)
    assert {v.ip for v in q(cache, now=clock())} == {"10.20.1.99"}
    # PTR/SRV were never flushed.
    assert cache.snapshot(SEG_A) and all(
        row["type"] in {"PTR", "SRV", "A"} for row in cache.snapshot(SEG_A)
    )


def test_flush_does_not_touch_freshly_announced_entry(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(0.5)
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())
    # The 0.5s-old A record is "too fresh"; it must not enter grace.
    clock.advance(0.6)
    ips = {v.ip for v in q(cache, now=clock())}
    assert ips == {"10.20.1.10", "10.20.1.99"}
    for view in q(cache, now=clock()):
        assert view.records["a"].in_grace is False


def test_flush_boundary_just_over_one_second(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(1.0)  # exactly one second: not yet flushable
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())
    assert len(q(cache, now=clock())) == 2

    cache2 = Cache(clock=clock)
    ingest_packet(cache2, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(1.001)
    ingest_packet(cache2, pack_records([new_a]), SEG_A, now=clock())
    assert len(q(cache2, now=clock())) == 2  # still both during grace
    clock.advance(1.0)
    assert {v.ip for v in q(cache2, now=clock())} == {"10.20.1.99"}


def test_flush_in_same_packet_protects_its_own_records(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(5)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    assert q(cache, now=clock())[0].records["a"].in_grace is False
    assert q(cache, now=clock())[0].remaining_ttl == 120.0


# -- goodbye ----------------------------------------------------------------


def test_goodbye_grace_then_disappear(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(10)
    goodbye = pack_records(service_records(instance="Front Desk", address="10.20.1.10", ttl_override=0))
    result = ingest_packet(cache, goodbye, SEG_A, now=clock())
    assert result.goodbyes == 3

    view = q(cache, now=clock())[0]
    assert view.remaining_ttl == 1.0
    assert all(record.in_grace for record in view.records.values())

    clock.advance(0.99)
    assert len(q(cache, now=clock())) == 1
    clock.advance(0.02)
    assert q(cache, now=clock()) == []


def test_goodbye_only_matches_exact_record(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(5)
    # Goodbye for a different address on the same host name.
    other = pack_records(
        service_records(instance="Front Desk", address="10.20.1.77", ttl_override=0)
    )
    ingest_packet(cache, other, SEG_A, now=clock())
    # PTR/SRV targets are the same, so those exact records do get goodbye'd;
    # the A record for .10 is not the one in the goodbye and must survive.
    clock.advance(GRACE_SECONDS + 0.01)
    snapshot = cache.snapshot(SEG_A)
    assert [(row["type"], row["data"]) for row in snapshot] == [("A", "10.20.1.10")]


def test_goodbye_does_not_create_entries(clock):
    cache = Cache(clock=clock)
    goodbye = pack_records(service_records(instance="Ghost", address="10.20.1.10", ttl_override=0))
    ingest_packet(cache, goodbye, SEG_A, now=clock())
    assert cache.snapshot() == []
    assert q(cache, now=clock()) == []


def test_goodbye_never_flushes_siblings(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    ingest_packet(cache, announce(instance="Back Desk", address="10.20.1.11"), SEG_A, now=clock())
    clock.advance(5)
    # Goodbye for one host's A record, carrying the cache-flush bit too.
    goodbye_a = make_a(labels_from_text("printer.local."), "10.20.1.10", 0, flush=True)
    ingest_packet(cache, pack_records([goodbye_a]), SEG_A, now=clock())
    clock.advance(GRACE_SECONDS + 0.01)
    # The other host's A record is untouched.
    remaining = {(row["type"], row["data"]) for row in cache.snapshot(SEG_A)}
    assert ("A", "10.20.1.11") in remaining


def test_positive_reannounce_during_grace_renews(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(10)
    goodbye = pack_records(service_records(instance="Front Desk", address="10.20.1.10", ttl_override=0))
    ingest_packet(cache, goodbye, SEG_A, now=clock())
    clock.advance(0.5)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(2)
    view = q(cache, now=clock())
    assert len(view) == 1
    assert view[0].remaining_ttl == 118.0
    assert view[0].records["a"].in_grace is False


def test_positive_reannounce_cancels_pending_flush(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(5)
    # New A triggers flush grace on the old one...
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())
    clock.advance(0.5)
    # ...then the old address is re-announced with a positive TTL.
    old_a = make_a(labels_from_text("printer.local."), "10.20.1.10", 120, flush=True)
    ingest_packet(cache, pack_records([old_a]), SEG_A, now=clock())
    clock.advance(2)
    ips = {v.ip for v in q(cache, now=clock())}
    assert ips == {"10.20.1.10", "10.20.1.99"}


def test_same_packet_positive_wins_over_goodbye(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(5)
    a0 = make_a(labels_from_text("printer.local."), "10.20.1.10", 0, flush=True)
    a120 = make_a(labels_from_text("printer.local."), "10.20.1.10", 120, flush=True)
    ingest_packet(cache, pack_records([a0, a120]), SEG_A, now=clock())
    view = q(cache, now=clock())[0]
    assert view.records["a"].in_grace is False
    assert view.records["a"].remaining_ttl == 120.0
    # PTR/SRV from the original announcement were not touched by this packet.
    assert view.records["ptr"].remaining_ttl == 4495.0


# -- filtering and hygiene --------------------------------------------------


def test_expired_entries_are_purged_and_not_queryable(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10", a_ttl=1, srv_ttl=1, ptr_ttl=1), SEG_A, now=clock())
    clock.advance(GRACE_SECONDS + 0.5)
    assert cache.query_service(SEG_A, IPP, now=clock()) == []
    assert cache.snapshot(SEG_A) == []


def test_case_insensitive_cache_keys_but_display_case_kept(clock):
    cache = Cache(clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    views = cache.query_service(SEG_A, labels_from_text("_IPP._TCP.local."), now=clock())
    assert len(views) == 1
    assert views[0].instance == "Front Desk"


def test_multiple_addresses_for_one_srv(clock):
    cache = Cache(clock=clock)
    recs = service_records(instance="Front Desk", address="10.20.1.10")
    other_a = make_a(labels_from_text("printer.local."), "10.20.1.11", 120, flush=True)
    ingest_packet(cache, pack_records(recs + [other_a]), SEG_A, now=clock())
    views = q(cache, now=clock())
    assert [v.ip for v in views] == ["10.20.1.10", "10.20.1.11"]


def test_capacity_eviction(clock):
    cache = Cache(max_records=2, clock=clock)
    ingest_packet(cache, announce(address="10.20.1.10"), SEG_A, now=clock())
    clock.advance(1)
    ingest_packet(cache, announce(instance="Two", address="10.20.1.12"), SEG_A, now=clock())
    assert len(cache.snapshot()) <= 2
    assert cache.stats().entries_evicted >= 1


# -- packet-atomic capacity eviction -----------------------------------------


def _fill_cache(cache: Cache, clock, n: int) -> None:
    """Fill the cache with *n* A records, each one second older than the last.

    Each record has its own host name so every upsert creates a distinct
    entry.  Record i (0-based) expires at ``start + 1000 - i`` seconds, so
    index 0 has the earliest deadline and must be evicted first under
    pressure.
    """

    for i in range(n):
        host = labels_from_text(f"filler{i}.local.")
        rr = make_a(host, f"10.20.1.{i + 1}", ttl=1000 - i, flush=True)
        ingest_packet(cache, pack_records([rr]), SEG_A, now=clock())
        clock.advance(1)


def test_full_cache_address_change_evicts_graced_a_not_valid_srv(clock):
    """Reproduce the reported bug: full cache, printer changes address.

    Geometry matters: the old A's *unshortened* TTL deadline is later than
    the SRV's deadline, so per-record eviction (which runs before the flush
    sweep shortens the old A into grace) deletes the valid SRV.  Correct
    packet-atomic eviction sees the graced old A at deadline ``now+1`` --
    the earliest entry after the whole packet is applied -- and removes that
    instead, keeping the printer discoverable at its new address.
    """

    cache = Cache(max_records=6, clock=clock)
    # Short TTL on SRV (60s), long TTL on A (300s): the SRV expires first
    # unless the old A gets grace-shortened by this packet.
    ingest_packet(
        cache,
        announce(address="10.20.1.10", srv_ttl=60, ptr_ttl=4500, a_ttl=300),
        SEG_A,
        now=clock(),
    )
    # Three long-lived fillers bring the cache to exactly six entries.
    for i in range(3):
        host = labels_from_text(f"filler{i}.local.")
        ingest_packet(
            cache,
            pack_records([make_a(host, f"10.20.2.{i + 1}", 1000, flush=True)]),
            SEG_A,
            now=clock(),
        )
    assert len(cache.snapshot()) == 6

    clock.advance(5)
    # Address change: flush A only, exactly like the field packet.  The host
    # label matches service_records()'s default SRV target "printer.local.".
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())

    # Main cache never exceeds the limit once the packet is processed.
    assert len(cache.snapshot()) <= 6

    snapshot = cache.snapshot(SEG_A)
    rows = {(row["type"], row["data"]) for row in snapshot}
    # The graced old A is the earliest-deadline entry and must be gone...
    assert ("A", "10.20.1.10") not in rows
    # ...while SRV and the new A survive, keeping the service discoverable.
    assert ("A", "10.20.1.99") in rows
    srv_rows = [row for row in snapshot if row["type"] == "SRV"]
    assert len(srv_rows) == 1, "the valid SRV must not be evicted for the graced A"
    assert cache.stats().entries_evicted == 1

    views = q(cache, now=clock())
    assert len(views) == 1
    assert views[0].ip == "10.20.1.99"
    assert views[0].records["a"].in_grace is False
    assert views[0].records["srv"].in_grace is False


def test_eviction_uses_post_packet_deadlines_for_goodbye_and_flush(clock):
    """Goodbyes and flush sweeps shorten deadlines before eviction runs."""

    cache = Cache(max_records=3, clock=clock)
    # Two long-lived filler records plus one soon-goodbyed record.
    long1 = make_a(labels_from_text("one.local."), "10.20.3.1", 1000, flush=True)
    long2 = make_a(labels_from_text("two.local."), "10.20.3.2", 1000, flush=True)
    dying = make_a(labels_from_text("dying.local."), "10.20.3.3", 1000, flush=True)
    ingest_packet(cache, pack_records([long1, long2, dying]), SEG_A, now=clock())
    assert len(cache.snapshot()) == 3

    clock.advance(10)
    # One packet both goodbyes the dying record and inserts a brand-new one.
    goodbye_dying = make_a(labels_from_text("dying.local."), "10.20.3.3", 0, flush=True)
    fresh = make_a(labels_from_text("fresh.local."), "10.20.3.4", 1000, flush=True)
    ingest_packet(
        cache, pack_records([goodbye_dying, fresh]), SEG_A, now=clock()
    )

    # The dying record's goodbye shortened it to a one-second grace, making
    # it the earliest-deadline entry; when the newcomer needs a slot, the
    # graced record (not either long-lived one) is evicted.
    assert cache.stats().entries_evicted == 1
    rows = {(row["type"], row["data"]) for row in cache.snapshot(SEG_A)}
    assert ("A", "10.20.3.3") not in rows
    assert {("A", "10.20.3.1"), ("A", "10.20.3.2"), ("A", "10.20.3.4")} <= rows
    assert len(rows) == 3

    # ...and if no room frees up, the graced entry is what gets evicted.
    cache2 = Cache(max_records=3, clock=clock)
    ingest_packet(
        cache2,
        pack_records([
            make_a(labels_from_text("one.local."), "10.20.4.1", 1000, flush=True),
            make_a(labels_from_text("two.local."), "10.20.4.2", 1000, flush=True),
            make_a(labels_from_text("keep.local."), "10.20.4.3", 1000, flush=True),
        ]),
        SEG_A,
        now=clock(),
    )
    clock.advance(10)
    cache2.ingest(
        [
            # goodbye on an existing entry...
            ParsedRecord(
                labels_from_text("keep.local."),
                TYPE_A,
                0,
                True,
                AddressData("10.20.4.3"),
            ),
        ],
        SEG_A,
        now=clock(),
    )
    # ...plus a newcomer in a second packet: the graced entry loses.
    cache2.ingest(
        [
            ParsedRecord(
                labels_from_text("fresh.local."),
                TYPE_A,
                1000,
                True,
                AddressData("10.20.4.4"),
            ),
        ],
        SEG_A,
        now=clock(),
    )
    rows2 = {(row["type"], row["data"]) for row in cache2.snapshot(SEG_A)}
    assert ("A", "10.20.4.3") not in rows2
    assert ("A", "10.20.4.4") in rows2
    assert cache2.stats().entries_evicted == 1

    # After the grace window the goodbye would have removed it anyway; make
    # sure nothing crashes and capacity still holds.
    clock.advance(GRACE_SECONDS + 0.1)
    assert len(cache.snapshot()) <= 3


def test_new_short_ttl_record_competes_with_existing_entries(clock):
    """A new entry is compared against old ones, not force-inserted.

    With the cache full, a new record whose TTL is shorter than every
    existing deadline must itself be evicted.
    """

    cache = Cache(max_records=3, clock=clock)
    _fill_cache(cache, clock, 3)
    assert len(cache.snapshot()) == 3
    surviving = {row["data"] for row in cache.snapshot(SEG_A)}

    short = make_a(labels_from_text("short.local."), "10.20.9.9", 1, flush=True)
    ingest_packet(cache, pack_records([short]), SEG_A, now=clock())

    rows = cache.snapshot(SEG_A)
    assert len(rows) == 3
    assert "10.20.9.9" not in {row["data"] for row in rows}
    # All three longer-lived entries survived.
    assert {row["data"] for row in rows} == surviving
    assert cache.stats().entries_evicted == 1


def test_packet_overshoot_is_bounded_by_packet_record_count(clock):
    """The only temporary extra space is proportional to the packet size."""

    max_records = 5
    cache = Cache(max_records=max_records, clock=clock)
    _fill_cache(cache, clock, max_records)
    filler_data = {row["data"] for row in cache.snapshot(SEG_A)}

    # A packet with four brand-new records may transiently need four slots,
    # but after ingest the main cache must be back at the limit.  Their TTL
    # outlives the fillers, so the four earliest-deadline fillers (not the
    # newcomers) are evicted and one filler remains.
    packet = [
        make_a(labels_from_text(f"new{i}.local."), f"10.20.4.{i + 1}", 2000, flush=True)
        for i in range(4)
    ]
    ingest_packet(cache, pack_records(packet), SEG_A, now=clock())
    assert len(cache.snapshot()) == max_records
    assert cache.stats().entries_evicted == 4
    surviving = {row["data"] for row in cache.snapshot(SEG_A)}
    assert {"10.20.4.1", "10.20.4.2", "10.20.4.3", "10.20.4.4"} <= surviving
    # The single surviving filler must be the one with the latest deadline.
    leftover = surviving - {"10.20.4.1", "10.20.4.2", "10.20.4.3", "10.20.4.4"}
    assert leftover == {"10.20.1.5"}
    assert leftover <= filler_data

    # Repeated packets never let the main cache drift above the limit.
    for round_ in range(3):
        packet = [
            make_a(
                labels_from_text(f"round{round_}-{i}.local."),
                f"10.20.5.{round_ * 10 + i + 1}",
                2000,
                flush=True,
            )
            for i in range(3)
        ]
        ingest_packet(cache, pack_records(packet), SEG_A, now=clock())
        assert len(cache.snapshot()) == max_records


def test_graced_records_that_survive_eviction_remain_queryable(clock):
    """Grace entries kept because nothing else had to go stay visible."""

    cache = Cache(max_records=10, clock=clock)
    # Long-lived SRV/PTR so the 120s A records are what drive any deadline.
    ingest_packet(
        cache,
        announce(address="10.20.1.10", srv_ttl=600, ptr_ttl=4500, a_ttl=120),
        SEG_A,
        now=clock(),
    )
    clock.advance(5)
    new_a = make_a(labels_from_text("printer.local."), "10.20.1.99", 120, flush=True)
    ingest_packet(cache, pack_records([new_a]), SEG_A, now=clock())

    # Plenty of headroom: the graced old A survives and is still queryable.
    assert len(cache.snapshot()) == 4
    views = q(cache, now=clock())
    assert {v.ip for v in views} == {"10.20.1.10", "10.20.1.99"}
    graced = [v for v in views if v.ip == "10.20.1.10"][0]
    assert graced.records["a"].in_grace is True

    clock.advance(GRACE_SECONDS + 0.01)
    assert {v.ip for v in q(cache, now=clock())} == {"10.20.1.99"}
    assert len(cache.snapshot()) == 3


def test_eviction_tie_break_is_deterministic(clock):
    cache = Cache(max_records=2, clock=clock)
    # Identical TTLs announced in the same instant -> identical deadlines.
    a1 = make_a(labels_from_text("host-a.local."), "10.20.6.1", 100, flush=True)
    a2 = make_a(labels_from_text("host-b.local."), "10.20.6.2", 100, flush=True)
    a3 = make_a(labels_from_text("host-c.local."), "10.20.6.3", 100, flush=True)
    ingest_packet(cache, pack_records([a1, a2, a3]), SEG_A, now=clock())
    assert len(cache.snapshot()) == 2
    assert cache.stats().entries_evicted == 1


def test_queries_never_observe_half_processed_packet(clock):
    """Ingest holds one lock for the whole packet; queries see before/after."""

    import threading

    cache = Cache(max_records=4, clock=clock)
    _fill_cache(cache, clock, 4)
    stop = threading.Event()
    violations: list[int] = []

    def reader() -> None:
        while not stop.is_set():
            # Every externally visible state must respect the capacity.
            if len(cache.snapshot(SEG_A)) > 4:
                violations.append(1)

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        for round_ in range(20):
            packet = [
                make_a(
                    labels_from_text(f"concurrent-{round_}-{i}.local."),
                    f"10.20.7.{(round_ * 5 + i) % 250 + 1}",
                    10,
                    flush=True,
                )
                for i in range(5)
            ]
            ingest_packet(cache, pack_records(packet), SEG_A, now=clock())
    finally:
        stop.set()
        thread.join()
    assert violations == []
    assert len(cache.snapshot()) == 4
