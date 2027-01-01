"""Local, read-only MCP server; consumes the checked-out metadata baseline only."""
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from research_catalog import Catalog

catalog=Catalog(Path(__file__).resolve().parents[1]/"research-intelligence")
server=FastMCP("Research Intelligence")

@server.tool()
def search_research(query:str="",topic:str="",repository:str="",limit:int=15)->dict:
    """Search public portfolio metadata using labels and curated concepts; no full source content."""
    return catalog.search(query,topic,repository,limit)

@server.tool()
def related_research(document_id:str,limit:int=15)->dict:
    """Return documents with shared topic and standards mention signals; no equivalence claim."""
    return catalog.related(document_id,limit)

@server.tool()
def standards_crosswalk(standard:str="")->dict:
    """Return corpus-level mentions and associated topics; not formal control mappings."""
    return {"standards":catalog.crosswalk(standard),"limitation":"Associations only; not formal compliance equivalence."}

@server.tool()
def research_signals()->dict:
    """Return coverage, freshness and reference signals relative to the published baseline."""
    return {"snapshot":catalog.index["generated_at"],"metrics":catalog.metrics,"changes":catalog.changes,
            "limitation":"Metadata signals; absence of corpus coverage is not a literature gap."}

if __name__=="__main__":
    server.run(transport="stdio")
