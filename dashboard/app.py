import sqlite3
import pandas as pd
import streamlit as st
from neo4j import GraphDatabase

st.set_page_config(page_title="Cloud Watchdog", layout="wide")
st.title("Cloud Attack Path Watchdog")

DB_PATH = "watchdog.db"

def load_findings():
    try:
        conn = sqlite3.connect(DB_PATH)
        df = pd.read_sql_query(
            "SELECT cloud, resource, issue, severity, detail, status, "
            "first_seen, last_seen, resolved_at FROM findings", conn)
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()

def load_paths():
    try:
        driver = GraphDatabase.driver("bolt://localhost:7687",
                                      auth=("neo4j", "password123"))
        with driver.session() as s:
            rows = s.run("""
                MATCH p = (n)-[*1..4]->(:AdminAccess)
                WHERE n:User OR n:LeakedKey
                RETURN labels(n)[0] AS type,
                       [x IN nodes(p) | coalesce(x.name, x.masked)] AS route
            """).data()
        driver.close()
        return rows
    except Exception as e:
        return str(e)

df = load_findings()

if df.empty:
    st.warning("No findings yet. Run: python -m engine.scheduler")
else:
    c1, c2, c3 = st.columns(3)
    c1.metric("Open", int((df.status == "open").sum()))
    c2.metric("Resolved", int((df.status == "resolved").sum()))
    c3.metric("Critical (open)",
              int(((df.severity == "Critical") & (df.status == "open")).sum()))

    order = ["Critical", "High", "Medium", "Low"]
    counts = (df[df.status == "open"].severity
              .value_counts().reindex(order, fill_value=0))
    st.subheader("Open findings by severity")
    st.bar_chart(counts)

    st.subheader("Findings")
    col_a, col_b = st.columns(2)
    sev = col_a.multiselect("Severity", order, default=order)
    stat = col_b.multiselect("Status", ["open", "resolved"], default=["open"])
    view = df[df.severity.isin(sev) & df.status.isin(stat)]
    st.dataframe(view, width="stretch")

st.subheader("IAM escalation paths (Neo4j)")
paths = load_paths()
if isinstance(paths, str):
    st.error(f"Neo4j not reachable: {paths}")
elif not paths:
    st.info("No paths. Run: python -m scanners.iam_graph")
else:
    for p in paths:
        st.write(f"**{p['type']}**: " + " → ".join(p["route"]))