import boto3

ENDPOINT = "http://localhost:4566"

def _client(service):
    return boto3.client(
        service,
        endpoint_url=ENDPOINT,
        aws_access_key_id="test",
        aws_secret_access_key="test",
        region_name="us-east-1",
    )

def s3_client():
    return _client("s3")

def iam_client():
    return _client("iam")

def sts_client():
    return _client("sts")