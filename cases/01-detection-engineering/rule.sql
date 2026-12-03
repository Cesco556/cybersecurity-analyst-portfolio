-- All timestamps are canonical UTC strings. Approval end is exclusive.
SELECT e.event_id
FROM events AS e
WHERE NOT EXISTS (
    SELECT 1 FROM approvals AS a
    WHERE a.host = e.host AND a.service = e.service
      AND a.publisher = e.publisher AND a.package_digest = e.package_digest
      AND e.package_digest <> ''
      AND a.start_utc <= e.time_utc AND e.time_utc < a.end_utc
)
ORDER BY e.event_id;
