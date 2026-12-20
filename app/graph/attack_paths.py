"""
Project Falcon Strike-AI
Attack Path Detection Engine

Identifies potential paths through a synthetic cloud graph.
Uses Neo4j Cypher and an illustrative risk-scoring heuristic.
"""

import os

from neo4j import GraphDatabase
from rich.console import Console
from rich.table import Table

console = Console()


# ---------------------------------------
# CONFIGURATION
# ---------------------------------------

LAB_ID = "000000000000"

DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")

URI = os.getenv("NEO4J_URI", "neo4j://localhost:7687")

USERNAME = os.getenv("NEO4J_USERNAME", "neo4j")


# ---------------------------------------
# CYPHER ATTACK PATH QUERY
# ---------------------------------------

ATTACK_PATH_QUERY = """
MATCH p =
    (source:CloudAsset {
        lab_id: $lab_id,
        type: 'external'
    })
    -[:REACHES|ROUTES_TO|USES_ROLE|CAN_ASSUME|CAN_ACCESS*1..8]->
    (target:CloudAsset {
        lab_id: $lab_id,
        type: 'storage'
    })

WHERE all(n IN nodes(p)
          WHERE n.lab_id = $lab_id)

AND all(r IN relationships(p)
        WHERE r.lab_id = $lab_id)

RETURN
    [n IN nodes(p) | {
        id: n.asset_id,
        name: n.name,
        type: n.type,
        exposure: n.exposure,
        permissions: n.permissions,
        classification: n.classification
    }] AS path_nodes,

    [r IN relationships(p) | type(r)] AS relationships,

    length(p) AS hops

ORDER BY hops ASC

LIMIT 10
"""


# ---------------------------------------
# RISK SCORING
# ---------------------------------------

def calculate_risk(path_nodes, relationships):

    score = 0
    factors = []

    # Public endpoint exposure.

    public_endpoint = any(
        node["type"] == "endpoint"
        and node.get("exposure") == "public"
        for node in path_nodes
    )

    if public_endpoint:
        score += 25
        factors.append("Public endpoint exposure (+25)")

    # Wildcard permissions.

    wildcard_permission = any(
        permission == "*" or permission.endswith(":*")
        for node in path_nodes
        for permission in (node.get("permissions") or [])
    )

    if wildcard_permission:
        score += 30
        factors.append("Wildcard permissions (+30)")

    # Sensitive storage target.

    target = path_nodes[-1]

    classification = (
        target.get("classification") or ""
    ).lower()

    if "sensitive" in classification:
        score += 25
        factors.append("Sensitive storage target (+25)")

    # Privilege transition.

    if "CAN_ASSUME" in relationships:
        score += 10
        factors.append("Role assumption relationship (+10)")

    # Complete external-to-storage path.

    if (
        path_nodes[0]["type"] == "external"
        and target["type"] == "storage"
    ):
        score += 10
        factors.append("External-to-storage path (+10)")

    score = min(score, 100)

    if score >= 85:
        severity = "CRITICAL"
    elif score >= 70:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity, factors


# ---------------------------------------
# ATTACK PATH ANALYSIS
# ---------------------------------------

def find_attack_paths(tx, lab_id):

    result = tx.run(
        ATTACK_PATH_QUERY,
        lab_id=lab_id
    )

    return [record.data() for record in result]


# ---------------------------------------
# MAIN APPLICATION
# ---------------------------------------

def main():

    password = os.getenv("NEO4J_PASSWORD")

    if not password:

        console.print(
            "[bold red]NEO4J_PASSWORD is missing.[/bold red]"
        )

        return

    driver = None

    try:

        driver = GraphDatabase.driver(
            URI,
            auth=(USERNAME, password)
        )

        driver.verify_connectivity()

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]Attack Path Detection Engine[/bold green]"
        )

        with driver.session(database=DATABASE) as session:

            paths = session.execute_read(
                find_attack_paths,
                LAB_ID
            )

        if not paths:

            console.print(
                "\n[yellow]No matching attack paths found.[/yellow]"
            )

            return

        results = []

        for path in paths:

            nodes = path["path_nodes"]

            relationships = path["relationships"]

            score, severity, factors = calculate_risk(
                nodes,
                relationships
            )

            results.append({
                "score": score,
                "severity": severity,
                "hops": path["hops"],
                "nodes": nodes,
                "relationships": relationships,
                "factors": factors
            })

        # Highest score first.

        results.sort(
            key=lambda item: item["score"],
            reverse=True
        )

        table = Table(
            title="Ranked Synthetic Attack Paths"
        )

        table.add_column("Rank")
        table.add_column("Risk Score")
        table.add_column("Severity")
        table.add_column("Hops")
        table.add_column("Path")

        for index, item in enumerate(results, start=1):

            path_names = [
                node["name"]
                for node in item["nodes"]
            ]

            path_text = " -> ".join(path_names)

            table.add_row(
                str(index),
                f'{item["score"]}/100',
                item["severity"],
                str(item["hops"]),
                path_text
            )

        console.print("\n")

        console.print(table)

        # Display risk factors.

        for index, item in enumerate(results, start=1):

            console.print(
                f"\n[bold yellow]Path {index} Risk Factors[/bold yellow]"
            )

            for factor in item["factors"]:

                console.print(f"  + {factor}")

        console.print(
            "\n[bold green]Attack path analysis completed.[/bold green]"
        )

        console.print(
            "[dim]Scores are illustrative prioritisation heuristics, "
            "not probabilities of successful compromise.[/dim]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Analysis failed: {type(error).__name__}: {error}[/bold red]"
        )

    finally:

        if driver is not None:
            driver.close()


if __name__ == "__main__":
    main()
