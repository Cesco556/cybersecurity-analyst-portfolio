from analyze import HERE, replay, report, rows

events = rows("events.csv")
approvals = rows("approvals.csv")
flagged = replay(events, approvals)
assert flagged == {"E07", "E08", "E09", "E10", "E11", "E12"}
assert report() == (HERE / "result.md").read_text()
# A missing package identity can never qualify for suppression.
missing = dict(events[0], package_digest="")
assert replay([missing], [dict(approvals[0], package_digest="")]) == {"E01"}
# At expiry an otherwise identical event must enter the queue.
boundary = dict(events[0], time_utc=approvals[0]["end_utc"])
assert replay([boundary], approvals) == {"E01"}
assert replay(events, []) == {event["event_id"] for event in events}
try:
    replay([dict(events[0], time_utc="2026-02-04T08:01:00+01:00")], approvals)
except ValueError:
    pass
else:
    raise AssertionError("Unsupported timezone format must not enter a text comparison")
print("Verified alert set, missing evidence, expiry and published report.")
