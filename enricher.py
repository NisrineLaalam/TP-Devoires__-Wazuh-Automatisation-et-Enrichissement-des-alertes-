def enrich_mock(summary: list[dict]) -> list[dict]:
    """Ajoute un score de réputation fictif + tag."""
    for item in summary:
        if item["count"] >= 20:
            item["reputation"] = "high_risk"
            item["score"] = 90
        elif item["count"] >= 5:
            item["reputation"] = "suspicious"
            item["score"] = 60
        else:
            item["reputation"] = "low"
            item["score"] = 20
        item["enriched"] = True
    return summary
