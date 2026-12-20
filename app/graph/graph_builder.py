"""
Project Falcon Strike-AI
Neo4j Synthetic Cloud Graph Builder
"""

import json
import os

from neo4j import GraphDatabase
from rich.console import Console

from app.collectors.synthetic_collector import load_environment

console = Console()


# Static allowlists prevent untrusted data from
# becoming Cypher labels or relationship types.

NODE_LABELS = {
    "external": "External",
    "endpoint": "Endpoint",
    "compute": "Compute",
    "iam_role": "IAMRole",
    "storage": "Storage"
}

RELATION_TYPES = {
    "reaches": "REACHES",
    "routes_to": "ROUTES_TO",
    "uses_role": "USES_ROLE",
    "can_assume": "CAN_ASSUME",
    "can_access": "CAN_ACCESS"
}


def build_graph(tx, environment):

    lab_id = environment.account_id

    # Remove previous data belonging only to
    # this synthetic lab, making imports repeatable.

    tx.run(
        """
        MATCH (n:CloudAsset {lab_id: $lab_id})
        DETACH DELETE n
        """,
        lab_id=lab_id
    )

    # Create cloud asset nodes.

    for node in environment.nodes:

        label = NODE_LABELS[node.type]

        query = f"""
        MERGE (n:CloudAsset {{
            lab_id: $lab_id,
            asset_id: $asset_id
        }})

        SET n:{label},
            n.name = $name,
            n.type = $type,
            n.exposure = $exposure,
            n.permissions = $permissions,
            n.classification = $classification,
            n.tags_json = $tags_json
        """

        tx.run(
            query,
            lab_id=lab_id,
            asset_id=node.id,
            name=node.name,
            type=node.type,
            exposure=node.exposure,
            permissions=node.permissions,
            classification=node.classification,
            tags_json=json.dumps(node.tags)
        ).consume()

    # Create relationships between cloud assets.

    for edge in environment.edges:

        relationship = RELATION_TYPES[edge.relation]

        query = f"""
        MATCH (source:CloudAsset {{
            lab_id: $lab_id,
            asset_id: $source
        }})

        MATCH (target:CloudAsset {{
            lab_id: $lab_id,
            asset_id: $target
        }})

        MERGE (source)-[r:{relationship}]->(target)

        SET r.lab_id = $lab_id
        """

        result = tx.run(
            query,
            lab_id=lab_id,
            source=edge.source,
            target=edge.target
        )

        result.consume()

    return {
        "nodes": len(environment.nodes),
        "relationships": len(environment.edges)
    }


def main():

    uri = os.getenv(
        "NEO4J_URI",
        "neo4j://localhost:7687"
    )

    username = os.getenv(
        "NEO4J_USERNAME",
        "neo4j"
    )

    password = os.getenv("NEO4J_PASSWORD")

    database = os.getenv(
        "NEO4J_DATABASE",
        "neo4j"
    )

    if not password:
        console.print(
            "[bold red]NEO4J_PASSWORD is missing.[/bold red]"
        )
        return

    driver = None

    try:

        # Load and validate the synthetic environment.

        environment = load_environment()

        console.print(
            "\n[bold cyan]FALCON STRIKE-AI[/bold cyan]"
        )

        console.print(
            "\n[bold green]Neo4j Attack Graph Builder[/bold green]"
        )

        driver = GraphDatabase.driver(
            uri,
            auth=(username, password)
        )

        driver.verify_connectivity()

        # Import everything in one transaction.

        with driver.session(database=database) as session:

            result = session.execute_write(
                build_graph,
                environment
            )

            node_count = session.run(
                """
                MATCH (n:CloudAsset {lab_id: $lab_id})
                RETURN count(n) AS total
                """,
                lab_id=environment.account_id
            ).single()["total"]

            relationship_count = session.run(
                """
                MATCH (a:CloudAsset {lab_id: $lab_id})
                      -[r]->(b:CloudAsset {lab_id: $lab_id})
                RETURN count(r) AS total
                """,
                lab_id=environment.account_id
            ).single()["total"]

        console.print(
            "\n[green]Graph construction successful![/green]"
        )

        console.print(
            f"\nNodes created: {node_count}"
        )

        console.print(
            f"Relationships created: {relationship_count}"
        )

        console.print(
            "\n[bold green]Synthetic cloud graph imported into Neo4j.[/bold green]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Graph construction failed: {type(error).__name__}: {error}[/bold red]"
        )

    finally:

        if driver is not None:
            driver.close()


if __name__ == "__main__":
    main()
