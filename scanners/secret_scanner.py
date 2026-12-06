import re, math

PATTERNS = {
    "AWS Access Key": (r"\b(AKIA|ASIA|LKIA)[0-9A-Z]{16}\b", "Critical"),
    "AWS Secret Key": (r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]", "Critical"),
    "GitHub Token":   (r"\bghp_[A-Za-z0-9]{36}\b", "Critical"),
    "Slack Token":    (r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "High"),
    "Private Key":    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Critical"),
}

# Sirf value capture hoti hai (group 1), poori "token = ..." expression nahi
GENERIC = r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-/+]{16,})['\"]"


def mask(s):
    if len(s) <= 8:
        return "*" * len(s)
    return s[:4] + "*" * (len(s) - 8) + s[-4:]


def entropy(s):
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def scan_text(text, source="unknown"):
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line_hits = []

        # 1) Specific patterns
        for name, (pattern, sev) in PATTERNS.items():
            for m in re.finditer(pattern, line):
                line_hits.append({
                    "type": name, "severity": sev, "source": source,
                    "line": lineno, "masked": mask(m.group(0)),
                    "raw": m.group(0),  # sirf memory me, DB/print me kabhi nahi
                })

        # 2) Generic secret: sirf tab jab is line pe specific match na ho
        if not line_hits:
            for m in re.finditer(GENERIC, line):
                line_hits.append({
                    "type": "Generic Secret", "severity": "High",
                    "source": source, "line": lineno,
                    "masked": mask(m.group(1)), "raw": m.group(1),
                })

        # 3) High-entropy quoted strings: sirf tab jab upar kuch na mila ho
        if not line_hits:
            for m in re.finditer(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]", line):
                tok = m.group(1)
                if entropy(tok) > 4.2:
                    line_hits.append({
                        "type": "High Entropy String", "severity": "Medium",
                        "source": source, "line": lineno,
                        "masked": mask(tok), "raw": tok,
                    })

        findings.extend(line_hits)
    return findings


if __name__ == "__main__":
    sample = '''
aws_key = "AKIAIOSFODNN7EXAMPLE"
token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
name = "hello world"
custom = "x9Fk2LmQ8vRt4ZpW7yBn3JdC6hGs1UaE"
'''
    for f in scan_text(sample, "sample.py"):
        print(f'[{f["severity"]:8}] {f["type"]:20} line {f["line"]}  {f["masked"]}')