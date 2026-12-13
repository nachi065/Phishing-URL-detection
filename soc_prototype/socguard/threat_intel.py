"""Threat-intelligence feeds: configuration, download, local store and matching.

Why combine feeds with the ML score?
------------------------------------
Feeds (OpenPhish, Phishing.Database, PhishTank, ...) are *reputation* data:
very precise for URLs someone has already reported, blind to brand-new ones.
The ML model is the opposite: it scores never-seen URLs from their structure,
but makes more mistakes. A SOC uses both. This module keeps local copies of
the feeds and answers "has this URL, host or domain been reported?".

Safety
------
* Only the feed *list file* is downloaded (HTTPS strongly preferred, with a
  timeout and a size cap). No URL inside a feed is ever visited.
* Feeds are stored in a local SQLite file (intel/intel.db), so lookups during
  analysis are offline and leak nothing.

Matching policy (state this in the report)
------------------------------------------
Phishing feeds:
  exact URL match ............. verdict = phishing (known indicator)
  same host ................... verdict = phishing, unless the host is a shared
                                platform (free hosting, shortener, document
                                sharing) or a popular site, where one bad page
                                says nothing about the rest of the host
  same registered domain only . note only ("domain has other reported URLs")
Popular-site lists (Tranco / Umbrella top-N):
  registered domain listed .... if the ML model says phishing, the verdict
                                becomes "review": popular sites are rarely
                                phishing *domains*, but their pages can be
                                compromised or abused, so a human decides.
Domain age (optional RDAP lookup, socguard.features.HostLookup.domain_age):
  registered >= 365 days ...... if the ML model says phishing, the verdict
                                becomes "review". Most phishing domains are
                                days or weeks old; an established company
                                domain is far more likely to be a false
                                alarm from the URL text alone. Old domains can
                                still be compromised, so a human decides.
                                Not applied to shared platforms (free hosting,
                                shorteners), where the platform's age says
                                nothing about the tenant. Unknown age = no
                                change.
"""


from __future__ import annotations

import argparse
import hashlib
import io
import json
import sqlite3
import urllib.request
import zipfile
from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .data_pipeline import _normalise, group_key
from .features import _matches_platform, parse_url
from .lists import HOSTING_PLATFORMS, SHORTENERS
from .sanitizer import refang

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "intel" / "intel.db"
DEFAULT_CONFIG = ROOT / "config" / "feeds.json"
MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024
USER_AGENT = "socguard-research/1.0 (academic project; list download only)"


@dataclass
class FeedConfig:
    name: str
    url: str
    kind: str = "phishing"         # "phishing" or "popular"
    fmt: str = "lines"             # "lines" (one URL per line), "rank_csv" (rank,domain)
                                   # or "csv" (CSV with a header row; see `column`)
    enabled: bool = True
    refresh_hours: int = 12
    top_n: int | None = None       # popular lists: keep only the top N domains
    notes: str = ""
    column: str | None = None      # fmt="csv": header of the column holding the URL/domain


# Feed URLs as known on 2026-11-20. Providers change URLs and terms; check each
# one (and its licence) before relying on it. Reachability from the build
# environment is noted, but the build environment blocks many hosts.
DEFAULT_FEEDS = [
    FeedConfig("OpenPhish Community", "https://openphish.com/feed.txt", "phishing", "lines",
               True, 12, None, "Free community feed; check the terms of use. "
               "Blocked from the build environment, not verified."),
    FeedConfig("Phishing.Database ACTIVE", "https://raw.githubusercontent.com/Phishing-Database/"
               "Phishing.Database/master/phishing-links-ACTIVE.txt", "phishing", "lines",
               True, 24, None, "Community list on GitHub, about 66 MB. Contains many old "
               "entries; 'ACTIVE' is the project's own status check. Verified reachable 2026-11-20."),
    FeedConfig("Tranco Top Sites", "https://tranco-list.eu/top-1m.csv.zip", "popular", "rank_csv",
               True, 168, 100000, "Research top-sites list. Blocked from the build "
               "environment, not verified."),
    FeedConfig("Cisco Umbrella Top 1M", "https://s3-us-west-1.amazonaws.com/umbrella-static/"
               "top-1m.csv.zip", "popular", "rank_csv", False, 168, 100000,
               "Ranked by DNS traffic, so it includes CDN/IoT names. Verified reachable 2026-11-20."),
    # Further free lists (no account, no key). Off until switched on; switching one
    # on in the app downloads it straight away.
    FeedConfig("Phishing.Database domains ACTIVE", "https://raw.githubusercontent.com/Phishing-Database/"
               "Phishing.Database/master/phishing-domains-ACTIVE.txt", "phishing", "lines",
               False, 24, None, "Same project as the links list, one phishing domain per line. A listed "
               "domain counts as a host match. Verified reachable 2026-11-20."),
    FeedConfig("URLhaus online URLs", "https://urlhaus.abuse.ch/downloads/text_online/", "phishing", "lines",
               False, 6, None, "abuse.ch list of malware-distribution URLs that are online now (malware, "
               "not phishing). Blocked from the build environment, not verified."),
    FeedConfig("Phishing Army blocklist", "https://phishing.army/download/phishing_army_blocklist.txt",
               "phishing", "lines", False, 24, None, "Phishing domains collected from several public "
               "sources. Blocked from the build environment, not verified."),
    FeedConfig("PhishTank verified online", "http://data.phishtank.com/data/online-valid.csv", "phishing",
               "csv", False, 24, None, "Verified phishing URLs. Downloads without an application key are "
               "rate-limited by PhishTank. Blocked from the build environment, not verified.", "url"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    feed TEXT NOT NULL, kind TEXT NOT NULL,
    url_norm TEXT, host TEXT, grp TEXT
);
CREATE INDEX IF NOT EXISTS idx_ind_url ON indicators(url_norm);
CREATE INDEX IF NOT EXISTS idx_ind_host ON indicators(host);
CREATE INDEX IF NOT EXISTS idx_ind_grp ON indicators(grp);
CREATE TABLE IF NOT EXISTS feed_status (
    feed TEXT PRIMARY KEY, last_update_utc TEXT, ok INTEGER, entries INTEGER,
    skipped INTEGER, source TEXT, sha256 TEXT, error TEXT
);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ================================================================ parsing
def _text_from_bytes(data: bytes) -> str:
    if data[:2] == b"PK":                          # zip archive: first member
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(z.namelist()[0])
    return data.decode("utf-8", errors="replace")


def _csv_column_values(text: str, column: str) -> list[str]:
    """Values of one named column from a CSV with a header row.
    Lines starting with '#' (comments used by some feeds) are ignored."""
    import csv

    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    reader = csv.reader(lines)
    header = next(reader, None)
    if not header:
        return []
    names = [h.strip().lower() for h in header]
    if column.strip().lower() not in names:
        raise ValueError(f"column {column!r} not found; columns are: {', '.join(header[:12])}")
    idx = names.index(column.strip().lower())
    return [r[idx] for r in reader if len(r) > idx]


def parse_feed(data: bytes, cfg: FeedConfig) -> tuple[list[tuple], int]:
    """Return (rows, skipped). rows = (url_norm, host, grp) tuples."""
    rows, skipped, seen = [], 0, set()
    text = _text_from_bytes(data)
    if cfg.fmt == "csv":
        values = _csv_column_values(text, cfg.column or "")
        # Re-use the two code paths below: popular lists become "rank,domain" lines.
        if cfg.kind == "popular":
            text = "\n".join(f"{i + 1},{v}" for i, v in enumerate(values))
            cfg = FeedConfig(**{**asdict(cfg), "fmt": "rank_csv"})
        else:
            text = "\n".join(values)
    for i, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        try:
            if cfg.fmt == "rank_csv":
                if cfg.top_n and i >= cfg.top_n:
                    break
                dom = line.split(",", 1)[1].strip().lower() if "," in line else line.lower()
                # Popular lists are about *domains*. Umbrella in particular
                # lists infrastructure host names (CDN nodes, API endpoints),
                # so keep only the registered domain.
                parse_url(dom)
                g = group_key(dom)
                key = (None, g, g)
            else:
                u = refang(line)
                if not u.lower().startswith(("http://", "https://")):
                    if "://" in u:                  # ftp:// etc.: not web URLs
                        skipped += 1
                        continue
                p = parse_url(u)
                key = (_normalise(u), p.host, group_key(u))
        except (ValueError, IndexError):
            skipped += 1
            continue
        if key not in seen:
            seen.add(key)
            rows.append(key)
    return rows, skipped


# ================================================================ store
class ThreatIntel:
    def __init__(self, db_path: str | Path = DEFAULT_DB, config_path: str | Path = DEFAULT_CONFIG):
        self.db_path = Path(db_path)
        self.config_path = Path(config_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._con()) as con:
            con.executescript(SCHEMA)

    def _con(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    # ------------------------------------------------------------ config
    def feeds(self) -> list[FeedConfig]:
        if self.config_path.exists():
            raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            feeds = [FeedConfig(**f) for f in raw]
            # Lists added to the defaults in a later version appear (switched off).
            have = {f.name for f in feeds}
            return feeds + [FeedConfig(**{**asdict(d), "enabled": False}) for d in DEFAULT_FEEDS
                            if d.name not in have]
        return [FeedConfig(**asdict(f)) for f in DEFAULT_FEEDS]

    def save_feeds(self, feeds: list[FeedConfig]) -> None:
        names = [f.name for f in feeds]
        if len(names) != len(set(names)):
            raise ValueError("Feed names must be unique.")
        for f in feeds:
            if f.kind not in ("phishing", "popular") or f.fmt not in ("lines", "rank_csv", "csv"):
                raise ValueError(f"Invalid kind/format for feed {f.name!r}.")
            if f.fmt == "csv" and not (f.column or "").strip():
                raise ValueError(f"Feed {f.name!r}: format 'csv' needs a column name.")
            if not f.url.lower().startswith(("https://", "http://")):
                raise ValueError(f"Feed {f.name!r}: URL must start with https:// or http://")
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(json.dumps([asdict(f) for f in feeds], indent=2), encoding="utf-8")

    def feed(self, name: str) -> FeedConfig:
        for f in self.feeds():
            if f.name == name:
                return f
        raise KeyError(name)

    # ---------------------------------------------------------- loading
    def _store(self, cfg: FeedConfig, data: bytes, source: str) -> dict:
        rows, skipped = parse_feed(data, cfg)
        with closing(self._con()) as con, con:
            con.execute("DELETE FROM indicators WHERE feed = ?", (cfg.name,))
            con.executemany("INSERT INTO indicators (feed, kind, url_norm, host, grp) VALUES (?,?,?,?,?)",
                            [(cfg.name, cfg.kind, *r) for r in rows])
            status = {"feed": cfg.name, "last_update_utc": _iso(_now()), "ok": 1,
                      "entries": len(rows), "skipped": skipped, "source": source,
                      "sha256": hashlib.sha256(data).hexdigest()[:16], "error": ""}
            con.execute("INSERT OR REPLACE INTO feed_status VALUES (:feed, :last_update_utc, :ok,"
                        " :entries, :skipped, :source, :sha256, :error)", status)
        return status

    def _record_error(self, name: str, error: str) -> dict:
        with closing(self._con()) as con, con:
            prev = con.execute("SELECT entries, last_update_utc, source, sha256 FROM feed_status"
                               " WHERE feed = ?", (name,)).fetchone()
            status = {"feed": name, "last_update_utc": prev[1] if prev else None, "ok": 0,
                      "entries": prev[0] if prev else 0, "skipped": 0,
                      "source": prev[2] if prev else None, "sha256": prev[3] if prev else None,
                      "error": f"{_iso(_now())}: {error}"[:500]}
            con.execute("INSERT OR REPLACE INTO feed_status VALUES (:feed, :last_update_utc, :ok,"
                        " :entries, :skipped, :source, :sha256, :error)", status)
        return status

    def refresh(self, name: str, timeout: float = 30.0) -> dict:
        """Download one feed's list file and replace its stored indicators.
        On failure the previous copy is kept and the error is recorded."""
        cfg = self.feed(name)
        if urlsplit(cfg.url).scheme not in ("https", "http"):
            return self._record_error(name, "only http(s) feed URLs are allowed")
        req = urllib.request.Request(cfg.url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(MAX_DOWNLOAD_BYTES + 1)
        except Exception as exc:  # network, HTTP or TLS error
            return self._record_error(name, f"{type(exc).__name__}: {exc}")
        if len(data) > MAX_DOWNLOAD_BYTES:
            return self._record_error(name, "file larger than the 200 MB safety cap")
        try:
            return self._store(cfg, data, "download")
        except Exception as exc:
            return self._record_error(name, f"could not parse: {exc}")

    def ingest_bytes(self, name: str, data: bytes) -> dict:
        """Load a feed file that the analyst downloaded by hand (offline fallback)."""
        return self._store(self.feed(name), data, "upload")

    def refresh_due(self) -> list[dict]:
        """Refresh every enabled feed whose copy is older than refresh_hours."""
        st = {s["feed"]: s for s in self.status()}
        out = []
        for f in self.feeds():
            if not f.enabled:
                continue
            last = st.get(f.name, {}).get("last_update_utc")
            if not last or _now() - datetime.fromisoformat(last.replace("Z", "+00:00")) > timedelta(hours=f.refresh_hours):
                out.append(self.refresh(f.name))
        return out

    def status(self) -> list[dict]:
        with closing(self._con()) as con:
            con.row_factory = sqlite3.Row
            stored = {r["feed"]: dict(r) for r in con.execute("SELECT * FROM feed_status")}
        rows = []
        for f in self.feeds():
            s = stored.get(f.name, {})
            rows.append({"feed": f.name, "kind": f.kind, "enabled": f.enabled,
                         "entries": s.get("entries", 0), "last_update_utc": s.get("last_update_utc"),
                         "ok": bool(s.get("ok")) if s else None, "source": s.get("source"),
                         "error": s.get("error", ""), "url": f.url})
        return rows

    # ---------------------------------------------------------- matching
    def lookup(self, url: str) -> list[dict]:
        """Matches for one URL in the enabled feeds (offline)."""
        p = parse_url(refang(url.strip()))
        norm, host, grp = _normalise(url.strip()), p.host, group_key(url.strip())
        enabled = {f.name for f in self.feeds() if f.enabled}
        if not enabled:
            return []
        q = ",".join("?" * len(enabled))
        with closing(self._con()) as con:
            hits = con.execute(
                f"SELECT DISTINCT feed, kind, url_norm = ? AS exact, host = ? AS same_host"
                f" FROM indicators WHERE feed IN ({q}) AND (url_norm = ? OR host = ? OR grp = ?)",
                (norm, host, *enabled, norm, host, grp)).fetchall()
        best: dict[str, dict] = {}
        rank = {"exact_url": 3, "host": 2, "domain": 1}
        for feed, kind, exact, same_host in hits:
            level = "exact_url" if exact else ("host" if same_host else "domain")
            if kind == "popular":
                level = "domain"
            cur = best.get(feed)
            if cur is None or rank[level] > rank[cur["match"]]:
                best[feed] = {"feed": feed, "kind": kind, "match": level}
        return sorted(best.values(), key=lambda m: -rank[m["match"]])

    def is_popular(self, matches: list[dict]) -> bool:
        return any(m["kind"] == "popular" for m in matches)


#: Domains registered at least this many days ago turn an ML "phishing"
#: verdict into "review" (see the policy above).
ESTABLISHED_DOMAIN_DAYS = 365


def combine(ml_probability: float, threshold: float, matches: list[dict], url: str,
            domain_age_days: int | None = None,
            min_age_days: int = ESTABLISHED_DOMAIN_DAYS) -> dict:
    """Fuse the ML score with feed matches and, if known, the registered
    domain's age (policy in the module docstring). domain_age_days None or < 0
    means unknown and changes nothing."""
    p = parse_url(refang(url.strip()))
    shared = _matches_platform(p, HOSTING_PLATFORMS) or _matches_platform(p, SHORTENERS)
    popular = any(m["kind"] == "popular" for m in matches)
    phish = [m for m in matches if m["kind"] == "phishing"]
    ml_verdict = "phishing" if ml_probability >= threshold else "benign"
    exact = [m for m in phish if m["match"] == "exact_url"]
    host = [m for m in phish if m["match"] == "host"]
    if exact:
        return {"verdict": "phishing", "source": "feed",
                "reason": f"Exact URL listed in {', '.join(m['feed'] for m in exact)}."}
    if host and not shared and not popular:
        return {"verdict": "phishing", "source": "feed",
                "reason": f"Host listed in {', '.join(m['feed'] for m in host)}."}
    notes = []
    if host or phish:
        notes.append(f"Other URLs on this {'host' if host else 'domain'} are listed in "
                     f"{', '.join(sorted({m['feed'] for m in phish}))}.")
    if popular and ml_verdict == "phishing":
        return {"verdict": "review", "source": "ml+feed",
                "reason": "ML score is high but the domain is on a popular-sites list: check for "
                          "a compromised page or an abused platform. " + " ".join(notes)}
    if (ml_verdict == "phishing" and not shared and domain_age_days is not None
            and domain_age_days >= min_age_days):
        years = domain_age_days / 365.25
        return {"verdict": "review", "source": "ml+age",
                "reason": f"ML score is high but the domain was registered {years:.1f} years ago "
                          f"({domain_age_days:,} days); most phishing domains are days or weeks old. "
                          "Check for a compromised or look-alike page. " + " ".join(notes)}
    return {"verdict": ml_verdict, "source": "ml",
            "reason": " ".join(notes) if notes else ("On a popular-sites list." if popular else "")}


# ============================================================ live test
def live_test(bundle, intel: ThreatIntel, n_phish: int = 1000, n_legit: int = 1000,
              exclude_groups: set | None = None, seed: int = 42) -> dict:
    """Score fresh feed URLs (phishing) and popular home pages (legitimate) with
    the ML model ONLY, excluding any domain seen in training.

    Feed matching is deliberately not used here: the URLs come from the feeds,
    so counting feed matches would test the feeds against themselves.
    """
    import numpy as np

    excl = exclude_groups or set()
    with closing(intel._con()) as con:
        ph = [r for r in con.execute(
            "SELECT url_norm, grp FROM indicators WHERE kind='phishing' AND url_norm IS NOT NULL"
            " ORDER BY random() LIMIT ?", (n_phish * 3,)) if r[1] not in excl]
        lg = [r for r in con.execute(
            "SELECT host, grp FROM indicators WHERE kind='popular' ORDER BY random() LIMIT ?",
            (n_legit * 3,)) if r[1] not in excl]
    ph, lg = ph[:n_phish], lg[:n_legit]
    if not ph or not lg:
        raise SystemExit("Need at least one refreshed phishing feed and one popular-sites list.")
    urls = [u for u, _ in ph] + [f"https://{h}/" for h, _ in lg]
    y = np.array([1] * len(ph) + [0] * len(lg))
    prob = bundle.predict_proba(urls)
    pred = (prob >= bundle.threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    return {
        "generated_utc": _iso(_now()), "model": bundle.schema["model_name"],
        "scope": bundle.scope, "threshold": bundle.threshold,
        "phishing_urls": len(ph), "legit_homepages": len(lg),
        "recall_on_feed_phishing": round(tp / len(ph), 4),
        "false_positive_rate_on_popular": round(fp / len(lg), 4),
        "precision": round(tp / max(tp + fp, 1), 4),
        "feeds": [s for s in intel.status() if s["entries"]],
        "caveats": [
            "Feed URLs can be old or already taken down; the model only sees the text.",
            "Legitimate samples are home pages of popular domains, which are easier than "
            "real legitimate traffic (deep links, small sites).",
            "Precision depends on the 1:1 class ratio chosen here, not on real-world prevalence.",
        ],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Threat-intel feeds: refresh, status, live test.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("refresh", help="download enabled feeds (or one with --feed)")
    r.add_argument("--feed")
    r.add_argument("--force", action="store_true", help="ignore refresh_hours")
    sub.add_parser("status")
    lt = sub.add_parser("livetest", help="score fresh feed URLs vs popular home pages")
    lt.add_argument("--n", type=int, default=1000)
    lt.add_argument("--train", default=str(ROOT / "data/processed/train.csv"),
                    help="training CSV whose domain groups are excluded")
    a = ap.parse_args(argv)
    intel = ThreatIntel()
    if a.cmd == "refresh":
        if a.feed:
            res = [intel.refresh(a.feed)]
        elif a.force:
            res = [intel.refresh(f.name) for f in intel.feeds() if f.enabled]
        else:
            res = intel.refresh_due()
        print(json.dumps(res, indent=2))
    elif a.cmd == "status":
        print(json.dumps(intel.status(), indent=2))
    else:
        import pandas as pd

        from .model_io import load_bundle
        excl = set(pd.read_csv(a.train, usecols=["group"])["group"]) if Path(a.train).exists() else set()
        rep = live_test(load_bundle(ROOT / "outputs/models"), intel, a.n, a.n, excl)
        out = ROOT / "outputs/reports/live_test.json"
        out.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(json.dumps({k: v for k, v in rep.items() if k != "feeds"}, indent=2))
        print(f"saved -> {out}")


if __name__ == "__main__":
    main()
