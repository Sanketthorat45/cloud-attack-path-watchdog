import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from botocore.exceptions import ClientError
from config import iam_client

iam = iam_client()

def safe(fn, **kw):
    try:
        return fn(**kw)
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("EntityAlreadyExists",):
            raise

def policy_doc(actions, resource="*"):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
    })

def trust_doc(principal_arn):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"AWS": principal_arn},
                       "Action": "sts:AssumeRole"}],
    })

ACCOUNT = "000000000000"

# --- Admin role (target) ---
safe(iam.create_role, RoleName="AdminRole",
     AssumeRolePolicyDocument=trust_doc(f"arn:aws:iam::{ACCOUNT}:user/dev-intern"))
iam.put_role_policy(RoleName="AdminRole", PolicyName="admin-all",
                    PolicyDocument=policy_doc("*"))

# --- Users ---
for u in ["dev-intern", "ci-bot", "readonly-user", "policy-editor"]:
    safe(iam.create_user, UserName=u)

iam.put_user_policy(UserName="dev-intern", PolicyName="assume-roles",
                    PolicyDocument=policy_doc("sts:AssumeRole",
                                              f"arn:aws:iam::{ACCOUNT}:role/AdminRole"))

iam.put_user_policy(UserName="ci-bot", PolicyName="ci-perms",
                    PolicyDocument=policy_doc(["iam:CreatePolicyVersion", "s3:ListBucket"]))

iam.put_user_policy(UserName="policy-editor", PolicyName="editor-perms",
                    PolicyDocument=policy_doc(["iam:AttachUserPolicy"]))

iam.put_user_policy(UserName="readonly-user", PolicyName="ro",
                    PolicyDocument=policy_doc(["s3:GetObject", "s3:ListBucket"]))

# ci-bot ki access key (leaked-key demo ke liye, LAB ONLY)
keys = iam.list_access_keys(UserName="ci-bot")["AccessKeyMetadata"]
if not keys:
    k = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    print("ci-bot key (LAB ONLY):", k["AccessKeyId"])
else:
    print("ci-bot key (LAB ONLY):", keys[0]["AccessKeyId"])

print("Users:", [u["UserName"] for u in iam.list_users()["Users"]])
print("Roles:", [r["RoleName"] for r in iam.list_roles()["Roles"]])