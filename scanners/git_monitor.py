import subprocess
from scanners.secret_scanner import scan_text

def added_lines(repo_path, commit):
    diff = subprocess.run(
        ["git", "-C", repo_path, "show", commit, "--unified=0", "--format="],
        capture_output=True, text=True, errors="ignore",
    ).stdout
    out, current_file = [], "unknown"
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            out.append((current_file, line[1:]))
    return out

def scan_commit(repo_path, commit):
    findings = []
    for fname, text in added_lines(repo_path, commit):
        for f in scan_text(text, f"{commit[:7]}:{fname}"):
            findings.append(f)
    return findings

def new_commits(repo_path, since=None):
    rng = f"{since}..HEAD" if since else "HEAD"
    return subprocess.run(
        ["git", "-C", repo_path, "rev-list", "--reverse", rng],
        capture_output=True, text=True,
    ).stdout.split()

if __name__ == "__main__":
    import sys
    repo = sys.argv[1] if len(sys.argv) > 1 else "."
    for c in new_commits(repo):
        for f in scan_commit(repo, c):
            print(f'[{f["severity"]:8}] {f["type"]:20} {f["source"]}  {f["masked"]}')