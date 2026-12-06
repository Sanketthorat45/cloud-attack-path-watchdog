import json
from fnmatch import fnmatch
from neo4j import GraphDatabase
from config import iam_client

NEO4J_URI = "bolt://localhost:7687"
NEO4J_AUTH = ("neo4j", "password123")

# Single-permission privesc techniques
PRIVESC = {
    "iam:CreatePolicyVersion":     "Apni policy ka admin version banao",
    "iam:SetDefaultPolicyVersion": "Purana permissive version activate karo",
    "iam:AttachUserPolicy":        "Khud pe admin policy attach karo",
    "iam:AttachRolePolicy":        "Role pe admin policy attach karo",
    "iam:PutUserPolicy":           "Khud pe inline admin policy daalo",
    "iam:PutRolePolicy":           "Role pe inline admin policy daalo",
    "iam:CreateAccessKey":         "Dusre user ki access key banao",
    "iam:CreateLoginProfile":      "Dusre user ka console password banao",
    "iam:UpdateAssumeRolePolicy":  "Role ka trust apne liye khol do",
}
# Multi-permission combos
COMBOS = [
    ({"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"},
     "PassRole + Lambda: powerful role ke saath code chalao"),
]

# ---------- 1. Collect ----------
def _statements(doc):
    st = doc.get("Statement", [])
    return st if isinstance(st, list) else [st]

def _as_list(x):
    return x if isinstance(x, list) else [x]

def _allowed(doc):
    """Allow statements ko (actions, resources) me todo."""
    out = []
    for s in _statements(doc):
        if s.get("Effect") == "Allow" and "Action" in s:
            out.append((_as_list(s["Action"]), _as_list(s.get("Resource", "*"))))
    return out

def _managed_doc(iam, arn):
    ver = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    return iam.get_policy_version(PolicyArn=arn, VersionId=ver)["PolicyVersion"]["Document"]

def collect():
    iam = iam_client()
    users, roles = [], []

    for u in iam.list_users()["Users"]:
        name = u["UserName"]
        docs = []
        for p in iam.list_user_policies(UserName=name)["PolicyNames"]:
            docs.append(iam.get_user_policy(UserName=name, PolicyName=p)["PolicyDocument"])
        for p in iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]:
            docs.append(_managed_doc(iam, p["PolicyArn"]))
        for g in iam.list_groups_for_user(UserName=name)["Groups"]:
            gn = g["GroupName"]
            for p in iam.list_group_policies(GroupName=gn)["PolicyNames"]:
                docs.append(iam.get_group_policy(GroupName=gn, PolicyName=p)["PolicyDocument"])
            for p in iam.list_attached_group_policies(GroupName=gn)["AttachedPolicies"]:
                docs.append(_managed_doc(iam, p["PolicyArn"]))
        users.append({"name": name, "arn": u["Arn"],
                      "perms": [x for d in docs for x in _allowed(d)]})

    for r in iam.list_roles()["Roles"]:
        name = r["RoleName"]
        docs = []
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            docs.append(iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"])
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            docs.append(_managed_doc(iam, p["PolicyArn"]))
        roles.append({"name": name, "arn": r["Arn"],
                      "trust": r["AssumeRolePolicyDocument"],
                      "perms": [x for d in docs for x in _allowed(d)]})
    return users, roles

# ---------- 2. Analyze ----------
def has_action(perms, needed):
    return any(fnmatch(needed.lower(), a.lower())
               for actions, _ in perms for a in actions)

def is_admin(perms):
    return any("*" in actions and "*" in res for actions, res in perms)

def can_assume(user, role):
    # (a) user ki policy me AssumeRole + role ARN match
    allowed = any(
        any(fnmatch("sts:assumerole", a.lower()) for a in actions)
        and any(fnmatch(role["arn"], r) for r in res)
        for actions, res in user["perms"]
    )
    # (b) role ki trust policy user ko allow kare
    trusted = False
    for s in _statements(role["trust"]):
        if s.get("Effect") != "Allow":
            continue
        aws = _as_list(s.get("Principal", {}).get("AWS", [])) if isinstance(s.get("Principal"), dict) else _as_list(s.get("Principal"))
        acct_root = user["arn"].split(":")[4]
        if user["arn"] in aws or "*" in aws or f"arn:aws:iam::{acct_root}:root" in aws:
            trusted = True
    return allowed and trusted

def find_techniques(perms):
    found = [(p, why) for p, why in PRIVESC.items() if has_action(perms, p)]
    for needed, why in COMBOS:
        if all(has_action(perms, n) for n in needed):
            found.append(("+".join(sorted(needed)), why))
    return found

# ---------- 3. Load into Neo4j ----------
def build_graph(users, roles):
    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    with driver.session() as s:
        s.run("MATCH (n) DETACH DELETE n")   # lab graph hai, har baar fresh
        s.run("MERGE (:AdminAccess {name:'AdminAccess'})")

        for u in users:
            s.run("MERGE (:User {name:$n, arn:$a})", n=u["name"], a=u["arn"])
            for tech, why in find_techniques(u["perms"]):
                s.run("""MATCH (u:User {name:$n}), (a:AdminAccess)
                         MERGE (u)-[:CAN_ESCALATE {technique:$t, why:$w}]->(a)""",
                      n=u["name"], t=tech, w=why)
            if is_admin(u["perms"]):
                s.run("""MATCH (u:User {name:$n}), (a:AdminAccess)
                         MERGE (u)-[:IS_ADMIN]->(a)""", n=u["name"])

        for r in roles:
            s.run("MERGE (:Role {name:$n, arn:$a})", n=r["name"], a=r["arn"])
            if is_admin(r["perms"]):
                s.run("""MATCH (r:Role {name:$n}), (a:AdminAccess)
                         MERGE (r)-[:IS_ADMIN]->(a)""", n=r["name"])

        for u in users:
            for r in roles:
                if can_assume(u, r):
                    s.run("""MATCH (u:User {name:$u}), (r:Role {name:$r})
                             MERGE (u)-[:CAN_ASSUME]->(r)""", u=u["name"], r=r["name"])

        result = s.run("""
            MATCH p = (u:User)-[:CAN_ASSUME|CAN_ESCALATE|IS_ADMIN*1..4]->(:AdminAccess)
            RETURN u.name AS user,
                   [x IN relationships(p) | type(x) + coalesce(':' + x.technique, '')] AS steps,
                   [n IN nodes(p) | n.name] AS route
        """)
        paths = [r.data() for r in result]
    driver.close()
    return paths

if __name__ == "__main__":
    users, roles = collect()
    paths = build_graph(users, roles)

    print(f"\nUsers: {len(users)}  Roles: {len(roles)}")
    print(f"\n=== Privilege escalation paths: {len(paths)} ===")
    for p in paths:
        print(f'  {p["user"]:15} ->  {" -> ".join(p["route"])}   {p["steps"]}')

    safe = {u["name"] for u in users} - {p["user"] for p in paths}
    print(f"\nNo path found for: {sorted(safe)}")