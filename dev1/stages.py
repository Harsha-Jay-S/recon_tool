"""Names shared by inputs, processed runs, and reports."""

STAGE_FILES = {
    "passive_recon": "passive-results.json",
    "active_recon": "active-results.json",
    "api_analysis": "api-findings.json",
}
LEGACY_FILES = {
    "passive_recon": "dev2.json",
    "active_recon": "dev3.json",
    "api_analysis": "dev4.json",
}
INPUT_ALIASES = {
    "passive_recon": "dns-results",
    "active_recon": "services",
    "api_analysis": "endpoints",
}
STAGE_LABELS = {
    "passive_recon": "Passive recon",
    "active_recon": "Active recon results",
    "api_analysis": "API and JavaScript analysis",
    "report": "Reporting",
}


def tool_name(stage, source):
    stem = source.stem
    if stem in (LEGACY_FILES[stage].removesuffix(".json"), INPUT_ALIASES[stage]):
        return STAGE_FILES[stage].removesuffix(".json")
    return stem
