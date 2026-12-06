import boto3

# LocalStack custom endpoint configuration
LOCALSTACK_URL = "http://localhost:4566"

s3_client = boto3.client('s3', endpoint_url=LOCALSTACK_URL, region_name='us-east-1', aws_access_key_id='test', aws_secret_access_key='test')
iam_client = boto3.client('iam', endpoint_url=LOCALSTACK_URL, region_name='us-east-1', aws_access_key_id='test', aws_secret_access_key='test')

def setup_lab():
    print("[+] Setting up vulnerable AWS resources in LocalStack...")
    
    # 1. Create Public Read S3 Bucket (Misconfiguration)
    bucket_name = "confidential-company-backups"
    try:
        s3_client.create_bucket(Bucket=bucket_name)
        s3_client.put_bucket_acl(Bucket=bucket_name, ACL='public-read')
        print(f"[✓] Created Vulnerable S3 Bucket: {bucket_name} (Public Read)")
    except Exception as e:
        print(f"[-] S3 Setup Error: {e}")
        
    # 2. Create Over-Privileged IAM Role (Privilege Escalation Risk)
    role_name = "DevOps_FullAccess_Role"
    
    try:
        iam_client.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
        )
        print(f"[✓] Created Vulnerable IAM Role: {role_name} (Wildcard Full Access)")
    except Exception as e:
        print(f"[-] IAM Setup Error: {e}")

    print("\n[🎉] Lab Environment Successfully Seeded!")

if __name__ == "__main__":
    setup_lab()