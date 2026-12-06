from scanners.s3_scanner import scan_all
from engine.storage import sync

new, resolved = sync(scan_all())

print(f"\n=== NEW findings: {len(new)} ===")
for f in new:
    print(f'  [{f["severity"]:8}] {f["resource"]:16} {f["issue"]} {f["detail"]}')

print(f"\n=== RESOLVED: {len(resolved)} ===")
for f in resolved:
    print(f'  {f["resource"]:16} {f["issue"]} {f["detail"]}')