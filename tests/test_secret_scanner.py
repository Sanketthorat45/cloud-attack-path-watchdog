from scanners.secret_scanner import scan_text, mask, entropy

def types(text):
    return [f["type"] for f in scan_text(text)]

def test_detects_aws_key():
    assert "AWS Access Key" in types('k = "AKIAIOSFODNN7EXAMPLE"')

def test_detects_localstack_key():
    assert "AWS Access Key" in types('k = "LKIAQAAAAAAAHHQ6UZKI"')

def test_detects_github_token():
    assert "GitHub Token" in types('t = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"')

def test_no_false_positive_on_normal_text():
    assert scan_text('name = "hello world"') == []

def test_specific_match_suppresses_generic_duplicate():
    res = scan_text('token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"')
    assert len(res) == 1

def test_mask_hides_middle():
    m = mask("AKIAIOSFODNN7EXAMPLE")
    assert m.startswith("AKIA") and m.endswith("MPLE") and "*" in m
    assert "IOSFODNN7EXA" not in m

def test_entropy_random_higher_than_repeated():
    assert entropy("x9Fk2LmQ8vRt4ZpW") > entropy("aaaaaaaaaaaaaaaa")