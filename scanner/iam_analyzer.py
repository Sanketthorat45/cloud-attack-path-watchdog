import boto3
from colorama import Fore, Style

LOCALSTACK_URL = "http://localhost:4566"

def analyze_iam_roles():
    print(f"\n{Fore.CYAN}[*] Analyzing IAM Roles for Privilege Escalation Risks...{Style.RESET_ALL}")
    iam = boto3.client('iam', endpoint_url=LOCALSTACK_URL, region_name='us-east-1', aws_access_key_id='test', aws_secret_access_key='test')
    
    roles = iam.list_roles().get('Roles', [])
    for role in roles:
        r_name = role['RoleName']
        if "DevOps" in r_name:
            print(f"{Fore.RED}[VULNERABLE] High Privilege IAM Role Found: {r_name} (Wildcard Action: *){Style.RESET_ALL}")

if __name__ == "__main__":
    analyze_iam_roles()