import sys
from neo4j import GraphDatabase
from config import iam_client
from scanners.git_monitor import new_commits, scan_commit
from scanners.iam_graph import NEO4J_URI, NEO4J_AUTH


def key_owners():
    """IAM se {access_key_id: user_name} map."""
    iam = iam_client()
    owners = {}
    for u in iam.list_users()["Users"]:
        for k in iam.list_access_keys(UserName=u["UserName"])["AccessKeyMetadata"]:
            owners[k["AccessKeyId"]] = u["UserName"]
    return owners


def link_leaks(repo_path):
    owners = key_owners()
    driver = GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH)
    linked = []
    with driver.session() as s:
        for commit in new_commits(repo_path):
            for f in scan_commit(repo_path, commit):
                if f["type"] != "AWS Access Key":
                    continue
                user = owners.get(f["raw"])
                if not user:
                    continue  # IAM me nahi hai: stale ya dusre account ki key
                s.run("""
                    MATCH (u:User {name:$user})
                    MERGE (k:LeakedKey {masked:$masked})
                    SET k.source = $source
                    MERGE (k)-[:BELONGS_TO]->(u)
                """, user=user, masked=f["masked"], source=f["source"])
                linked.append((f["masked"], f["source"], user))
        paths = s.run("""
            MATCH p = (k:LeakedKey)-[:BELONGS_TO]->(u:User)
                      -[:CAN_ASSUME|CAN_ESCALATE|IS_ADMIN*1..4]->(:AdminAccess)
            RETURN k.masked AS key, k.source AS src,
                   [n IN nodes(p) | coalesce(n.name, n.masked)] AS route
        """).data()
    driver.close()
    return linked, paths


if __name__ == "__main__":
    repo = sys.argv[1] if len(sys.argv) > 1 else "."
    linked, paths = link_leaks(repo)

    print(f"Leaked keys matched to IAM users: {len(linked)}")
    for masked, src, user in linked:
        print(f"  {masked}  ({src})  ->  user {user}")

    print(f"\n=== Leaked key -> AdminAccess paths: {len(paths)} ===")
    for p in paths:
        route = " -> ".join(p["route"][1:])
        print(f"  {p['key']} -> {route}")