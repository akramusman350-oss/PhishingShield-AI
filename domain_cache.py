"""
PhishShield AI - Domain Age Cache (SQLite + In-Memory LRU)
==========================================================
Two-tier caching system for WHOIS domain age lookups.

Tier 1: In-memory LRU cache (instant, current session only)
Tier 2: SQLite on-disk cache (persists between sessions)

Rules:
  - Entries expire after 30 days
  - Thread-safe via threading.Lock()
  - Batch commits every 100 writes
  - On startup, expired entries are purged
  - Returns -1 for failed lookups (unknown, NOT new)
  - Separate whois_failed flag so model knows data is missing
"""

import os
import sqlite3
import threading
import time
import logging
from datetime import datetime, timedelta
from cachetools import LRUCache

logger = logging.getLogger("PhishShield.DomainCache")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
CACHE_EXPIRY_DAYS = 30
LRU_MAX_SIZE = 10_000
BATCH_COMMIT_SIZE = 100

# ---------------------------------------------------------------------------
# SQLite Schema
# ---------------------------------------------------------------------------
CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS domain_cache (
    domain TEXT PRIMARY KEY,
    age_days INTEGER,
    lookup_failed INTEGER DEFAULT 0,
    cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP
);
"""

PURGE_EXPIRED_SQL = """
DELETE FROM domain_cache WHERE expires_at < ?;
"""

INSERT_SQL = """
INSERT OR REPLACE INTO domain_cache (domain, age_days, lookup_failed, cached_at, expires_at)
VALUES (?, ?, ?, ?, ?);
"""

SELECT_SQL = """
SELECT age_days, lookup_failed, expires_at FROM domain_cache WHERE domain = ?;
"""


class DomainCache:
    """
    Thread-safe two-tier domain age cache.

    Usage:
        cache = DomainCache("data/domain_cache.db")
        age, failed = cache.get("google.com")   # returns (None, None) if miss
        cache.set("google.com", age_days=9125, lookup_failed=False)
    """

    def __init__(self, db_path="data/domain_cache.db"):
        self.db_path = db_path
        self._lock = threading.Lock()
        self._lru = LRUCache(maxsize=LRU_MAX_SIZE)
        self._pending_writes = 0

        # Ensure parent directory exists
        os.makedirs(os.path.dirname(db_path) if os.path.dirname(db_path) else ".", exist_ok=True)

        # Initialize SQLite
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(CREATE_TABLE_SQL)
        self._conn.commit()

        # Purge expired on startup
        self._purge_expired()

        logger.info("DomainCache initialized: %s (LRU max=%d)", db_path, LRU_MAX_SIZE)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get(self, domain):
        """
        Look up a domain in the cache.

        Returns:
            (age_days, lookup_failed)  if found and not expired
            (None, None)               if not cached or expired
        """
        domain = domain.lower().strip()

        # Tier 1: LRU memory cache
        if domain in self._lru:
            entry = self._lru[domain]
            if entry["expires_at"] > datetime.now():
                return entry["age_days"], entry["lookup_failed"]
            else:
                del self._lru[domain]

        # Tier 2: SQLite disk cache
        with self._lock:
            cursor = self._conn.execute(SELECT_SQL, (domain,))
            row = cursor.fetchone()

        if row is None:
            return None, None

        age_days, lookup_failed, expires_at_str = row
        expires_at = datetime.fromisoformat(expires_at_str)

        if expires_at < datetime.now():
            # Expired — delete and return miss
            with self._lock:
                self._conn.execute("DELETE FROM domain_cache WHERE domain = ?", (domain,))
                self._conn.commit()
            return None, None

        # Promote to LRU
        self._lru[domain] = {
            "age_days": age_days,
            "lookup_failed": bool(lookup_failed),
            "expires_at": expires_at,
        }

        return age_days, bool(lookup_failed)

    def set(self, domain, age_days, lookup_failed=False):
        """
        Store a domain age result in both tiers.
        """
        domain = domain.lower().strip()
        now = datetime.now()
        expires_at = now + timedelta(days=CACHE_EXPIRY_DAYS)

        # Tier 1: LRU
        self._lru[domain] = {
            "age_days": age_days,
            "lookup_failed": lookup_failed,
            "expires_at": expires_at,
        }

        # Tier 2: SQLite (batched)
        with self._lock:
            self._conn.execute(INSERT_SQL, (
                domain,
                age_days,
                int(lookup_failed),
                now.isoformat(),
                expires_at.isoformat(),
            ))
            self._pending_writes += 1

            if self._pending_writes >= BATCH_COMMIT_SIZE:
                self._conn.commit()
                self._pending_writes = 0

    def flush(self):
        """Force commit any pending writes."""
        with self._lock:
            if self._pending_writes > 0:
                self._conn.commit()
                self._pending_writes = 0

    def close(self):
        """Flush and close the database connection."""
        self.flush()
        self._conn.close()

    def stats(self):
        """Return cache statistics."""
        with self._lock:
            cursor = self._conn.execute("SELECT COUNT(*) FROM domain_cache")
            disk_count = cursor.fetchone()[0]
        return {
            "lru_size": len(self._lru),
            "lru_max": LRU_MAX_SIZE,
            "disk_entries": disk_count,
            "pending_writes": self._pending_writes,
        }

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _purge_expired(self):
        """Delete all expired entries from SQLite."""
        with self._lock:
            cursor = self._conn.execute(PURGE_EXPIRED_SQL, (datetime.now().isoformat(),))
            purged = cursor.rowcount
            self._conn.commit()
        if purged > 0:
            logger.info("Purged %d expired domain cache entries.", purged)

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Standalone test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys

    print("=" * 60)
    print("DomainCache — Quick Self-Test")
    print("=" * 60)

    db_path = "data/domain_cache_test.db"

    # Clean up from previous runs
    if os.path.exists(db_path):
        os.remove(db_path)

    cache = DomainCache(db_path)

    # Test 1: Insert 3 domains
    print("\n--- Test 1: Insert 3 domains ---")
    cache.set("google.com", age_days=9125, lookup_failed=False)
    cache.set("github.com", age_days=6205, lookup_failed=False)
    cache.set("sketchy-phish.xyz", age_days=-1, lookup_failed=True)
    cache.flush()
    print("  Inserted: google.com (9125 days), github.com (6205 days), sketchy-phish.xyz (-1, failed)")

    # Test 2: Retrieve them
    print("\n--- Test 2: Retrieve all 3 ---")
    for domain in ["google.com", "github.com", "sketchy-phish.xyz"]:
        age, failed = cache.get(domain)
        print(f"  {domain:30s} -> age_days={age}, lookup_failed={failed}")

    # Test 3: Retrieve non-existent domain
    print("\n--- Test 3: Non-existent domain ---")
    age, failed = cache.get("doesnotexist.example")
    print(f"  doesnotexist.example -> age_days={age}, lookup_failed={failed}")
    assert age is None and failed is None, "FAIL: expected (None, None)"
    print("  PASS: returns (None, None)")

    # Test 4: Check expiry by creating an already-expired entry
    print("\n--- Test 4: Expired entry ---")
    with cache._lock:
        expired_time = (datetime.now() - timedelta(days=31)).isoformat()
        cache._conn.execute(INSERT_SQL, (
            "expired-domain.com", 100, 0,
            expired_time,
            expired_time,  # expires_at is in the past
        ))
        cache._conn.commit()
    age, failed = cache.get("expired-domain.com")
    print(f"  expired-domain.com -> age_days={age}, lookup_failed={failed}")
    assert age is None and failed is None, "FAIL: expired entry should return None"
    print("  PASS: expired entry correctly returns (None, None)")

    # Test 5: Case insensitivity
    print("\n--- Test 5: Case insensitivity ---")
    age, failed = cache.get("GOOGLE.COM")
    print(f"  GOOGLE.COM -> age_days={age}, lookup_failed={failed}")
    assert age == 9125, "FAIL: case-insensitive lookup failed"
    print("  PASS: case-insensitive lookup works")

    # Test 6: Stats
    print("\n--- Test 6: Cache stats ---")
    stats = cache.stats()
    print(f"  {stats}")

    # Cleanup
    cache.close()
    os.remove(db_path)

    print("\n" + "=" * 60)
    print("ALL TESTS PASSED")
    print("=" * 60)
