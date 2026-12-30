"""Collect Python graph facts while keeping syntax trees local to one file."""

from __future__ import annotations

import ast
from collections.abc import Mapping
from dataclasses import dataclass, field

from vibecheck.filesystem import FileIndex, SourceFile
from vibecheck.graph.extractors.api import ApiCall, RouteDef, django_url_views
from vibecheck.graph.extractors.api.api_calls import _python_api_calls
from vibecheck.graph.extractors.api.python_routes import _python_routes
from vibecheck.graph.extractors.database import DbQuery
from vibecheck.graph.extractors.database.sql import _python_sql_queries
from vibecheck.graph.extractors.env import EnvRead, _python_reads
from vibecheck.graph.extractors.python import ImportRef, _python_imports, parse_python
from vibecheck.graph.extractors.services import ServiceCall, _python_service_calls
from vibecheck.graph.node_builder import _python_exports


@dataclass(slots=True)
class _PythonFacts:
    routes: list[RouteDef] = field(default_factory=list)
    api_calls: list[ApiCall] = field(default_factory=list)
    imports: list[ImportRef] = field(default_factory=list)
    env_reads: list[EnvRead] = field(default_factory=list)
    service_calls: list[ServiceCall] = field(default_factory=list)
    queries: list[DbQuery] = field(default_factory=list)
    exports: dict[str, tuple[str, ...]] = field(default_factory=dict)

    def add_source(self, source: SourceFile, django_views: Mapping[str, str]) -> None:
        tree = parse_python(source)
        self.exports[source.relative] = _python_exports(tree)
        if tree is None:
            return
        # Preserve breadth-first order for alias resolution and same-line observations.
        nodes = tuple(ast.walk(tree))
        self.routes.extend(_python_routes(source, nodes, django_views))
        self.api_calls.extend(_python_api_calls(source, nodes))
        self.imports.extend(_python_imports(source, nodes))
        self.env_reads.extend(_python_reads(source, nodes))
        self.service_calls.extend(_python_service_calls(source, tree, nodes))
        self.queries.extend(_python_sql_queries(source, nodes))


def collect_python_facts(index: FileIndex) -> _PythonFacts:
    # A later URL declaration can override a view defined in any earlier file.
    django_views = django_url_views(index.iter_text((".py",)))
    facts = _PythonFacts()
    for source in index.iter_text((".py",)):
        facts.add_source(source, django_views)
    return facts
