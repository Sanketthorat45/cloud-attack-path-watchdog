import os
from apscheduler.schedulers.blocking import BlockingScheduler
from scanners.s3_scanner import scan_all
from scanners.iam_graph import collect, build_graph
from scanners.leak_linker import link_leaks
from engine.storage import sync
from engine.alerts import alert_new, alert_resolved, alert_text

LAB_REPO = os.getenv("WATCH_REPO", r"..\leaky-repo")
_seen_leaks = set()

def storage_job():
    new, resolved = sync(scan_all())
    alert_new(new)
    alert_resolved(resolved)
    print(f"[storage] new={len(new)} resolved={len(resolved)}")

def iam_job():
    users, roles = collect()
    paths = build_graph(users, roles)
    print(f"[iam] {len(paths)} escalation paths")

def secrets_job():
    iam_job()  # graph fresh banao, kyunki build_graph purane nodes delete karta hai
    linked, paths = link_leaks(LAB_REPO)
    for masked, src, user in linked:
        if (masked, src) not in _seen_leaks:
            _seen_leaks.add((masked, src))
            alert_text(f"LEAKED KEY {masked} in {src} belongs to IAM user {user}")
    print(f"[secrets] linked={len(linked)}")

if __name__ == "__main__":
    storage_job(); secrets_job()   # start hote hi ek baar chalao
    sched = BlockingScheduler()
    sched.add_job(storage_job, "interval", minutes=1, id="storage")
    sched.add_job(secrets_job, "interval", minutes=2, id="secrets")
    print("Watchdog running. Ctrl+C se band karo.")
    sched.start()