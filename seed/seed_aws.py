import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from botocore.exceptions import ClientError
from config import s3_client

s3 = s3_client()

def make_bucket(name):
    try:
        s3.create_bucket(Bucket=name)
    except ClientError as e:
        if e.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise

def disable_block(bucket):
    try:
        s3.delete_public_access_block(Bucket=bucket)
    except ClientError:
        pass

def public_policy(bucket, action="s3:GetObject"):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": action,
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    })

# 1) ACL se public
make_bucket("public-data")
s3.put_bucket_ownership_controls(
    Bucket="public-data",
    OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]},
)
disable_block("public-data")
s3.put_bucket_acl(Bucket="public-data", ACL="public-read")
s3.put_object(Bucket="public-data", Key="customers.csv", Body=b"name,email\nraj,raj@test.com")

# 2) Policy se public (read)
make_bucket("policy-leaky")
disable_block("policy-leaky")
s3.put_bucket_policy(Bucket="policy-leaky", Policy=public_policy("policy-leaky"))

# 3) Policy se public (write, Critical)
make_bucket("world-writable")
disable_block("world-writable")
s3.put_bucket_policy(Bucket="world-writable", Policy=public_policy("world-writable", "s3:*"))

# 4) Control: private, flag NAHI hona chahiye
make_bucket("private-safe")
s3.put_public_access_block(
    Bucket="private-safe",
    PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True,
        "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
    },
)

print("Seeded:", [b["Name"] for b in s3.list_buckets()["Buckets"]])