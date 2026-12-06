from scanners.iam_graph import find_techniques, is_admin, can_assume

def perms(actions, res="*"):
    return [(actions if isinstance(actions, list) else [actions], [res])]

def test_create_policy_version_flagged():
    t = [x[0] for x in find_techniques(perms(["iam:CreatePolicyVersion"]))]
    assert "iam:CreatePolicyVersion" in t

def test_readonly_not_flagged():
    assert find_techniques(perms(["s3:GetObject", "s3:ListBucket"])) == []

def test_passrole_lambda_combo():
    p = perms(["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"])
    assert len(find_techniques(p)) == 1

def test_is_admin():
    assert is_admin(perms("*"))
    assert not is_admin(perms("s3:*"))

def test_can_assume_needs_both_policy_and_trust():
    arn_user = "arn:aws:iam::000000000000:user/a"
    arn_role = "arn:aws:iam::000000000000:role/R"
    user = {"arn": arn_user, "perms": perms("sts:AssumeRole", arn_role)}
    trusted = {"arn": arn_role, "perms": [], "trust": {"Statement": [
        {"Effect": "Allow", "Principal": {"AWS": arn_user}, "Action": "sts:AssumeRole"}]}}
    untrusted = {"arn": arn_role, "perms": [], "trust": {"Statement": []}}
    assert can_assume(user, trusted)
    assert not can_assume(user, untrusted)