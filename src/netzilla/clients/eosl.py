"""EOSL.ai — hardware end-of-sale and end-of-service-life dates.

Endpoints: GET https://eosl.ai/cell/{part}.txt        (one-line part status)
           GET https://eosl.ai/api/v1/families.json   (index of all families)
           GET https://eosl.ai/api/v1/family/{slug}.json
Auth:      none. Keyless lookups are free, one product at a time, up to
           10 a day per address (50 with EOSL.ai's free key); lists of part
           numbers need a key from 1 March 2027.

EOSL.ai asks anyone who shows its dates to "credit EOSL.ai and link back", so
every LIFECYCLE panel built from it says "source: EOSL.ai (eosl.ai)". (Its
CC BY 4.0 licence covered only the dataset files it published until
23 November 2026; netzilla never downloaded or ships those.)

Every date carries the URL of the vendor bulletin it came from, which is the
reason this source survived the trim: the answer is verifiable.
"""

from __future__ import annotations

import re

from ..cache import TTL
from ..services import ApiResult, Services

BASE = "https://eosl.ai"


def _headers(services: Services) -> dict:
    return {"Accept": "application/json"}


async def part_status(services: Services, part: str) -> ApiResult:
    """Quick one-line status for an exact part number."""
    slug = part.strip().lower()
    result = await services.fetch(
        source="eosl",
        url=f"{BASE}/cell/{slug}.txt",
        headers={"Accept": "text/plain", **_headers(services)},
        expect="text",
        cache_key=f"eosl:cell:{slug}",
        ttl=TTL["eosl"],
        ok_statuses=(200, 404),
    )
    if not result.ok:
        return result
    text = (result.data or "").strip()
    if not text or "<" in text[:1]:
        return ApiResult.failure(
            "eosl", f"'{part}' is not in the EOSL.ai database."
        )
    return ApiResult.success("eosl", text, cached=result.cached)


async def families(services: Services) -> ApiResult:
    """The full family index — cached for a week, then searched locally."""
    result = await services.fetch(
        source="eosl",
        url=f"{BASE}/api/v1/families.json",
        headers=_headers(services),
        cache_key="eosl:families",
        ttl=TTL["eosl"],
    )
    if not result.ok:
        return result
    payload = result.data
    items = payload if isinstance(payload, list) else (payload or {}).get("families", [])
    return ApiResult.success("eosl", items or [], cached=result.cached)


async def family(services: Services, slug: str) -> ApiResult:
    return await services.fetch(
        source="eosl",
        url=f"{BASE}/api/v1/family/{slug}.json",
        headers=_headers(services),
        cache_key=f"eosl:family:{slug}",
        ttl=TTL["eosl"],
    )


def _words(text: str) -> str:
    """Lower case, with hyphens, slashes and underscores as spaces, so
    'catalyst 3850' meets the slug 'cisco-catalyst-3850'."""
    return " ".join(re.sub(r"[-_/]+", " ", text.lower()).split())


def search_families(items: list, term: str, limit: int = 25) -> list[dict]:
    """Local search over the cached family index (slug, vendor, series, line,
    category, name). A family matches when it contains what was typed, or
    when every word typed starts one of its words, in any order — so
    'catalyst 3850' and '3850 cisco' both find cisco-catalyst-3850."""
    phrase = _words(term)
    words = phrase.split()
    if not words:
        return []
    hits = []
    for item in items:
        if not isinstance(item, dict):
            continue
        haystack = _words(" ".join(
            str(item.get(field, ""))
            for field in ("slug", "vendor", "series", "line", "category", "name")
        ))
        tokens = haystack.split()
        if phrase in haystack or all(
            any(token.startswith(word) for token in tokens) for word in words
        ):
            hits.append(item)
        if len(hits) >= limit:
            break
    return hits


def family_rows(items: list[dict]) -> list[list[object]]:
    rows = []
    for item in items:
        status = item.get("status")
        if isinstance(status, dict):
            status = status.get("label") or status.get("key")
        rows.append([
            item.get("vendor", "—"),
            item.get("series") or item.get("line") or "—",
            item.get("category", "—"),
            status or "—",
            item.get("eosl") or item.get("endOfServiceLife") or "—",
            item.get("slug", "—"),
        ])
    return rows


def sku_group_rows(detail: dict) -> list[list[object]]:
    rows = []
    for group in detail.get("skuGroups") or []:
        rows.append([
            group.get("label", "—"),
            group.get("endOfSale") or "—",
            group.get("endOfServiceLife") or "—",
            "computed" if group.get("eoslComputed") else "published",
            group.get("replacement") or "—",
            len(group.get("skus") or []),
        ])
    return rows
