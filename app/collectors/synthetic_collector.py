"""
Falcon Strike-AI
Synthetic Cloud Environment Collector
"""

import json
from pathlib import Path

from pydantic import BaseModel, Field
from rich.console import Console

console = Console()


class CloudNode(BaseModel):
    id: str
    type: str
    name: str
    exposure: str | None = None
    permissions: list[str] = Field(default_factory=list)
    classification: str | None = None
    tags: dict[str, str] = Field(default_factory=dict)


class CloudEdge(BaseModel):
    source: str
    target: str
    relation: str


class CloudEnvironment(BaseModel):
    schema_version: str
    environment_name: str
    cloud_provider: str
    account_id: str
    region: str
    nodes: list[CloudNode]
    edges: list[CloudEdge]


def load_environment():

    project_root = Path(__file__).resolve().parents[2]

    data_file = project_root / "data" / "lab_environment.json"

    with data_file.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    environment = CloudEnvironment.model_validate(data)

    node_ids = {node.id for node in environment.nodes}

    for edge in environment.edges:
        if edge.source not in node_ids:
            raise ValueError(f"Unknown source: {edge.source}")

        if edge.target not in node_ids:
            raise ValueError(f"Unknown target: {edge.target}")

    return environment


def main():

    console.print("\n[bold cyan]FALCON STRIKE-AI[/bold cyan]")

    console.print("\n[bold green]Synthetic Cloud Collector[/bold green]")

    try:
        environment = load_environment()

        console.print("\n[green]Collection successful![/green]")

        console.print(f"Environment: {environment.environment_name}")
        console.print(f"Provider: {environment.cloud_provider}")
        console.print(f"Region: {environment.region}")

        console.print(f"\nTotal Nodes: {len(environment.nodes)}")
        console.print(f"Total Relationships: {len(environment.edges)}")

        console.print("\n[bold]CLOUD ASSETS[/bold]")

        for node in environment.nodes:
            console.print(f" - {node.name} ({node.type})")

        console.print("\n[bold]RELATIONSHIPS[/bold]")

        for edge in environment.edges:
            console.print(
                f" - {edge.source} "
                f"--[{edge.relation}]--> "
                f"{edge.target}"
            )

    except Exception as error:
        console.print(f"\n[bold red]Error: {error}[/bold red]")


if __name__ == "__main__":
    main()
