import os

from neo4j import GraphDatabase
from rich.console import Console

console = Console()


def verify_connection():

    uri = os.getenv("NEO4J_URI", "neo4j://localhost:7687")

    username = os.getenv("NEO4J_USERNAME", "neo4j")

    password = os.getenv("NEO4J_PASSWORD")

    database = os.getenv("NEO4J_DATABASE", "neo4j")

    if not password:
        raise RuntimeError(
            "NEO4J_PASSWORD is missing. Configure it in PowerShell."
        )

    with GraphDatabase.driver(
        uri,
        auth=(username, password)
    ) as driver:

        driver.verify_connectivity()

        records, summary, keys = driver.execute_query(
            "RETURN 1 AS result",
            database_=database
        )

        if not records:
            raise RuntimeError("Database returned no test result.")

        return records[0]["result"], database


def main():

    console.print("\n[bold cyan]FALCON STRIKE-AI[/bold cyan]")

    console.print("\n[bold green]Neo4j Connection Test[/bold green]")

    try:

        result, database = verify_connection()

        console.print("\n[green]Connection successful![/green]")

        console.print(f"Database: {database}")

        console.print(f"Test Query Result: {result}")

        console.print(
            "\n[bold green]Python is successfully connected to Neo4j.[/bold green]"
        )

    except Exception as error:

        console.print(
            f"\n[bold red]Connection failed: {type(error).__name__}: {error}[/bold red]"
        )


if __name__ == "__main__":
    main()
