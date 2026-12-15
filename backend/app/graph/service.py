"""Neo4j entity graph service — graph-based investigation.

Extracts entities (ip, domain, user, host, file, email) from alerts and links
them to alerts/cases. Supports neighborhood lookup and shortest-path queries so
analysts can pivot across related indicators.
"""

from __future__ import annotations

import os
import re
from typing import Any

from neo4j import GraphDatabase

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password")


class GraphService:
    def __init__(self) -> None:
        self.driver = GraphDatabase.driver(
            NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD)
        )

    def close(self) -> None:
        self.driver.close()

    # ---------- schema ----------

    def ensure_constraints(self) -> None:
        with self.driver.session() as session:
            session.run(
                "CREATE CONSTRAINT entity_value IF NOT EXISTS "
                "FOR (e:Entity) REQUIRE e.value IS UNIQUE"
            )
            session.run(
                "CREATE CONSTRAINT alert_id IF NOT EXISTS "
                "FOR (a:Alert) REQUIRE a.id IS UNIQUE"
            )
            session.run(
                "CREATE CONSTRAINT case_id IF NOT EXISTS "
                "FOR (c:Case) REQUIRE c.id IS UNIQUE"
            )

    # ---------- write ----------

    def index_alert(
        self, alert_id: int, alert: dict[str, Any], case_id: int | None = None
    ) -> None:
        """Store an alert node and its entities, linking entities to the alert."""
        with self.driver.session() as session:
            session.execute_write(
                self._index_alert_tx, alert_id, alert, case_id
            )

    @staticmethod
    def _index_alert_tx(tx, alert_id, alert, case_id):
        tx.run(
            "MERGE (a:Alert {id: $id}) "
            "SET a.source = $source, a.severity = $severity, "
            "a.description = $description, a.timestamp = $ts",
            id=alert_id,
            source=alert.get("source", ""),
            severity=alert.get("severity", ""),
            description=alert.get("description", ""),
            ts=alert.get("@timestamp", ""),
        )
        entities = GraphService._extract_entities(alert)
        for etype, value in entities:
            tx.run(
                "MERGE (e:Entity {value: $value}) "
                "ON CREATE SET e.type = $type "
                "WITH e "
                "MATCH (a:Alert {id: $aid}) "
                "MERGE (a)-[:MENTIONS]->(e)",
                type=etype,
                value=value,
                aid=alert_id,
            )
        if case_id is not None:
            tx.run(
                "MERGE (c:Case {id: $cid}) "
                "WITH c "
                "MATCH (a:Alert {id: $aid}) "
                "MERGE (a)-[:IN_CASE]->(c)",
                cid=case_id,
                aid=alert_id,
            )

    def link_entities(
        self, entity_a: tuple[str, str], entity_b: tuple[str, str], rel: str = "CO_OCCURS"
    ) -> None:
        """Create a relationship between two entities (e.g. ip -> domain)."""
        with self.driver.session() as session:
            session.execute_write(
                self._link_tx, entity_a, entity_b, rel
            )

    @staticmethod
    def _link_tx(tx, a, b, rel):
        tx.run(
            "MERGE (ea:Entity {type: $ta, value: $va}) "
            "MERGE (eb:Entity {type: $tb, value: $vb}) "
            f"MERGE (ea)-[:{rel}]->(eb)",
            ta=a[0], va=a[1], tb=b[0], vb=b[1],
        )

    # ---------- read ----------

    def neighborhood(self, value: str, hops: int = 1) -> dict[str, Any]:
        """Return entities and relationships within N hops of a value."""
        with self.driver.session() as session:
            result = session.run(
                f"MATCH (e:Entity {{value: $val}})-[*0..{hops}]-(n:Entity) "
                "RETURN DISTINCT n.type AS type, n.value AS value",
                val=value,
            )
            nodes = [{"type": r["type"], "value": r["value"]} for r in result]
            rels = []
            for node in nodes:
                if node["value"] != value:
                    rels.append({"source": value, "target": node["value"], "label": "related"})
            return {"root": value, "nodes": nodes, "relationships": rels}

    def shortest_path(self, src: str, dst: str) -> dict[str, Any] | None:
        """Shortest entity path between two values."""
        with self.driver.session() as session:
            result = session.run(
                "MATCH (a:Entity {value: $src}), (b:Entity {value: $dst}), "
                "p = shortestPath((a)-[*..10]-(b)) RETURN p LIMIT 1",
                src=src, dst=dst,
            )
            record = result.single()
            if not record:
                return None
            path = record["p"]
            nodes = [n["value"] for n in path.nodes]
            return {"source": src, "target": dst, "path": nodes, "hops": len(nodes) - 1}

    # ---------- helpers ----------

    IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    DOMAIN_RE = re.compile(r"\b[a-z0-9.-]+\.[a-z]{2,}\b", re.I)
    USER_RE = re.compile(r"\buser[:=]\s*(\S+)", re.I)

    @classmethod
    def _extract_entities(cls, alert: dict) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        text = str(alert.get("full_log", "")) + " " + str(alert.get("raw", ""))
        for ip in cls.IP_RE.findall(text):
            found.append(("ip", ip))
        for m in cls.USER_RE.finditer(text):
            found.append(("user", m.group(1)))
        for top_ip_key in ("srcip", "dstip"):
            if alert.get(top_ip_key):
                found.append(("ip", str(alert[top_ip_key])))
        agent = alert.get("agent") or {}
        if isinstance(agent, dict) and agent.get("name"):
            found.append(("host", str(agent["name"])))
        data = alert.get("data") or {}
        for key in ("srcip", "dstip", "user", "username", "host", "hostname"):
            if data.get(key):
                if key in ("srcip", "dstip"):
                    etype = "ip"
                elif key in ("user", "username"):
                    etype = "user"
                else:
                    etype = "host"
                found.append((etype, str(data[key])))
        # de-dup preserving order
        seen = set()
        out = []
        for item in found:
            if item not in seen:
                seen.add(item)
                out.append(item)
        return out


_graph: GraphService | None = None


def get_graph() -> GraphService:
    global _graph
    if _graph is None:
        _graph = GraphService()
    return _graph
