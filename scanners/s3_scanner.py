import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from config import s3_client

PUBLIC_URIS = ("AllUsers", "AuthenticatedUsers")

def finding(resource, issue, severity, detail=""):
    return {
        "cloud": "aws",
        "resource": resource,
        "issue": issue,
        "severity": severity,
        "detail": detail,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

def fully_blocked(s3, name):
    try:
        cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        return all(cfg.values())
    except ClientError:
        return False

def check_bucket(s3, name):
    results = []
    blocked = fully_blocked(s3, name)

    acl = s3.get_bucket_acl(Bucket=name)
    for g in acl["Grants"]:
        uri = g["Grantee"].get("URI", "")
        if uri.endswith(PUBLIC_URIS):
            perm = g["Permission"]
            sev = "Critical" if perm in ("WRITE", "FULL_CONTROL") else "High"
            results.append(finding(name, "ACL_PUBLIC", sev, f"{uri.split('/')[-1]}:{perm}"))

    try:
        pol = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
        for st in pol["Statement"]:
            principal = st.get("Principal")
            is_public = principal == "*" or principal == {"AWS": "*"}
            if st["Effect"] == "Allow" and is_public and "Condition" not in st:
                actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
                risky = any(a == "*" or a == "s3:*" or a.startswith("s3:Put") or a.startswith("s3:Delete")
                            for a in actions)
                results.append(finding(name, "POLICY_PUBLIC",
                                       "Critical" if risky else "High", ",".join(actions)))
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise

    if blocked:
        for r in results:
            r["severity"] = "Low"
            r["detail"] += " (mitigated by PublicAccessBlock)"
    elif results:
        results.append(finding(name, "NO_PUBLIC_ACCESS_BLOCK", "Medium"))

    return results

def scan_all():
    s3 = s3_client()
    out = []
    for b in s3.list_buckets()["Buckets"]:
        out.extend(check_bucket(s3, b["Name"]))
    return out

if __name__ == "__main__":
    for f in scan_all():
        print(f'[{f["severity"]:8}] {f["resource"]:16} {f["issue"]:22} {f["detail"]}')