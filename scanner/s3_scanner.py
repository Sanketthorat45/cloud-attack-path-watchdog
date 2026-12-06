import boto3
from colorama import Fore, Style

LOCALSTACK_URL = "http://localhost:4566"

def scan_s3_buckets():
    print(f"\n{Fore.CYAN}[*] Scanning S3 Buckets for Public ACL Vulnerabilities...{Style.RESET_ALL}")
    s3 = boto3.client('s3', endpoint_url=LOCALSTACK_URL, region_name='us-east-1', aws_access_key_id='test', aws_secret_access_key='test')
    
    response = s3.list_buckets()
    buckets = response.get('Buckets', [])
    
    for b in buckets:
        name = b['Name']
        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl['Grants']:
                grantee = grant.get('Grantee', {})
                if grantee.get('Type') == 'Group' and 'AllUsers' in grantee.get('URI', ''):
                    print(f"{Fore.RED}[VULNERABLE] Public S3 Bucket Detected: {name} (ACL: Public-Read){Style.RESET_ALL}")
        except Exception as e:
            print(f"{Fore.YELLOW}[!] Error reading ACL for {name}: {e}{Style.RESET_ALL}")

if __name__ == "__main__":
    scan_s3_buckets()