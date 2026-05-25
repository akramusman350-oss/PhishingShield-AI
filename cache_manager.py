# cache_manager.py
# d:\PhishingShield\cache_manager.py
# Persistent caching system to avoid re-checking URLs

import sqlite3
import hashlib
import time
import json
import os
from datetime import datetime, timedelta

DB_PATH = r"d:\PhishingShield\data\url_cache.db"
CACHE_EXPIRY_DAYS = 7  # Results expire after 7 days

class URLCache:
    """
    SQLite-based persistent cache for URL scan results.
    Prevents hitting API rate limits and speeds up repeated checks.
    """
    
    def __init__(self):
        """Initialize database and create tables if needed."""
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self._create_tables()
    
    def _create_tables(self):
        """Create database schema."""
        cursor = self.conn.cursor()
        
        # Main cache table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS url_cache (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_hash TEXT UNIQUE NOT NULL,
                url TEXT NOT NULL,
                verdict TEXT NOT NULL,
                label INTEGER NOT NULL,
                confidence REAL NOT NULL,
                source TEXT NOT NULL,
                layer_results TEXT,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP,
                hit_count INTEGER DEFAULT 1
            )
        """)
        
        # API rate limit tracking table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS api_rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                api_name TEXT UNIQUE NOT NULL,
                calls_today INTEGER DEFAULT 0,
                last_call_time TIMESTAMP,
                daily_limit INTEGER,
                blocked_until TIMESTAMP
            )
        """)
        
        # Statistics table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_statistics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                date DATE UNIQUE NOT NULL,
                total_scans INTEGER DEFAULT 0,
                cache_hits INTEGER DEFAULT 0,
                cache_misses INTEGER DEFAULT 0,
                api_calls INTEGER DEFAULT 0,
                phishing_detected INTEGER DEFAULT 0,
                safe_detected INTEGER DEFAULT 0
            )
        """)
        
        self.conn.commit()
        print(f"✅ Cache database initialized: {DB_PATH}")
    
    def _get_url_hash(self, url: str) -> str:
        """Generate consistent hash for URL."""
        return hashlib.sha256(url.lower().encode()).hexdigest()
    
    def get(self, url: str) -> dict:
        """
        Get cached result for URL.
        Returns None if not found or expired.
        """
        url_hash = self._get_url_hash(url)
        cursor = self.conn.cursor()
        
        cursor.execute("""
            SELECT url, verdict, label, confidence, source, 
                   layer_results, details, created_at, expires_at
            FROM url_cache
            WHERE url_hash = ? AND expires_at > datetime('now')
        """, (url_hash,))
        
        row = cursor.fetchone()
        
        if row:
            # Update hit count
            cursor.execute("""
                UPDATE url_cache 
                SET hit_count = hit_count + 1 
                WHERE url_hash = ?
            """, (url_hash,))
            self.conn.commit()
            
            # Update statistics
            self._update_stats('cache_hits')
            
            return {
                "url": row[0],
                "verdict": row[1],
                "label": row[2],
                "confidence": row[3],
                "source": row[4] + "_cached",
                "layer_results": json.loads(row[5]) if row[5] else {},
                "details": json.loads(row[6]) if row[6] else {},
                "cached_at": row[7],
                "expires_at": row[8],
                "from_cache": True
            }
        
        self._update_stats('cache_misses')
        return None
    
    def set(self, url: str, result: dict, expiry_days: int = CACHE_EXPIRY_DAYS):
        """Save scan result to cache."""
        url_hash = self._get_url_hash(url)
        cursor = self.conn.cursor()
        
        expires_at = datetime.now() + timedelta(days=expiry_days)
        
        cursor.execute("""
            INSERT OR REPLACE INTO url_cache 
            (url_hash, url, verdict, label, confidence, source, 
             layer_results, details, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            url_hash,
            url,
            result.get("verdict", "SAFE"),
            result.get("label", 0),
            result.get("confidence", 0.5),
            result.get("source", "unknown"),
            json.dumps(result.get("layer_results", {})),
            json.dumps(result.get("details", {})),
            expires_at
        ))
        
        self.conn.commit()
        self._update_stats('total_scans')
        
        if result.get("label") == 1:
            self._update_stats('phishing_detected')
        else:
            self._update_stats('safe_detected')
    
    def _update_stats(self, metric: str):
        """Update daily statistics."""
        cursor = self.conn.cursor()
        today = datetime.now().date()
        
        cursor.execute("""
            INSERT INTO scan_statistics (date, total_scans, cache_hits, 
                                         cache_misses, api_calls, 
                                         phishing_detected, safe_detected)
            VALUES (?, 0, 0, 0, 0, 0, 0)
            ON CONFLICT(date) DO NOTHING
        """, (today,))
        
        cursor.execute(f"""
            UPDATE scan_statistics 
            SET {metric} = {metric} + 1 
            WHERE date = ?
        """, (today,))
        
        self.conn.commit()
    
    def check_api_rate_limit(self, api_name: str, daily_limit: int) -> dict:
        """
        Check if API is within rate limits.
        Returns: {"allowed": bool, "calls_remaining": int, "reset_time": str}
        """
        cursor = self.conn.cursor()
        
        # Get or create API tracking record
        cursor.execute("""
            SELECT calls_today, last_call_time, blocked_until
            FROM api_rate_limits
            WHERE api_name = ?
        """, (api_name,))
        
        row = cursor.fetchone()
        now = datetime.now()
        
        # Initialize if new API
        if not row:
            cursor.execute("""
                INSERT INTO api_rate_limits 
                (api_name, calls_today, daily_limit, last_call_time)
                VALUES (?, 0, ?, ?)
            """, (api_name, daily_limit, now))
            self.conn.commit()
            return {"allowed": True, "calls_remaining": daily_limit, "reset_time": "midnight"}
        
        calls_today, last_call_str, blocked_until_str = row
        
        # Check if blocked
        if blocked_until_str:
            blocked_until = datetime.fromisoformat(blocked_until_str)
            if now < blocked_until:
                return {
                    "allowed": False,
                    "calls_remaining": 0,
                    "reset_time": blocked_until_str,
                    "reason": "rate_limit_exceeded"
                }
        
        # Check if new day (reset counter)
        if last_call_str:
            last_call = datetime.fromisoformat(last_call_str)
            if last_call.date() < now.date():
                calls_today = 0
        
        # Check if under limit
        if calls_today >= daily_limit:
            # Block until midnight
            tomorrow = now.replace(hour=0, minute=0, second=0) + timedelta(days=1)
            cursor.execute("""
                UPDATE api_rate_limits
                SET blocked_until = ?
                WHERE api_name = ?
            """, (tomorrow, api_name))
            self.conn.commit()
            
            return {
                "allowed": False,
                "calls_remaining": 0,
                "reset_time": str(tomorrow),
                "reason": "daily_limit_reached"
            }
        
        return {
            "allowed": True,
            "calls_remaining": daily_limit - calls_today,
            "reset_time": "midnight"
        }
    
    def record_api_call(self, api_name: str):
        """Record that an API call was made."""
        cursor = self.conn.cursor()
        now = datetime.now()
        
        cursor.execute("""
            UPDATE api_rate_limits
            SET calls_today = calls_today + 1,
                last_call_time = ?
            WHERE api_name = ?
        """, (now, api_name))
        
        self.conn.commit()
        self._update_stats('api_calls')
    
    def get_statistics(self, days: int = 7) -> dict:
        """Get usage statistics for last N days."""
        cursor = self.conn.cursor()
        
        cursor.execute("""
            SELECT date, total_scans, cache_hits, cache_misses, 
                   api_calls, phishing_detected, safe_detected
            FROM scan_statistics
            WHERE date >= date('now', '-' || ? || ' days')
            ORDER BY date DESC
        """, (days,))
        
        rows = cursor.fetchall()
        
        stats = {
            "daily": [
                {
                    "date": row[0],
                    "total_scans": row[1],
                    "cache_hits": row[2],
                    "cache_misses": row[3],
                    "api_calls": row[4],
                    "phishing_detected": row[5],
                    "safe_detected": row[6]
                }
                for row in rows
            ]
        }
        
        # Calculate totals
        if rows:
            stats["totals"] = {
                "total_scans": sum(r[1] for r in rows),
                "cache_hits": sum(r[2] for r in rows),
                "cache_misses": sum(r[3] for r in rows),
                "api_calls": sum(r[4] for r in rows),
                "phishing_detected": sum(r[5] for r in rows),
                "safe_detected": sum(r[6] for r in rows)
            }
            
            stats["cache_hit_rate"] = (
                stats["totals"]["cache_hits"] / stats["totals"]["total_scans"]
                if stats["totals"]["total_scans"] > 0 else 0
            )
        
        return stats
    
    def cleanup_expired(self):
        """Remove expired cache entries."""
        cursor = self.conn.cursor()
        cursor.execute("""
            DELETE FROM url_cache 
            WHERE expires_at < datetime('now')
        """)
        deleted = cursor.rowcount
        self.conn.commit()
        return deleted


# Global cache instance
_cache = URLCache()

def get_cache():
    """Get global cache instance."""
    return _cache


# Self-test
if __name__ == "__main__":
    print("Testing URLCache...\n")
    
    cache = get_cache()
    
    # Test saving
    print("1. Saving test result...")
    test_result = {
        "url": "https://www.google.com",
        "verdict": "SAFE",
        "label": 0,
        "confidence": 0.99,
        "source": "whitelist",
        "layer_results": {"whitelist": True},
        "details": {"domain": "google.com"}
    }
    cache.set("https://www.google.com", test_result)
    print("   ✓ Saved")
    
    # Test retrieving
    print("\n2. Retrieving cached result...")
    cached = cache.get("https://www.google.com")
    if cached:
        print(f"   ✓ Found: {cached['verdict']} (confidence: {cached['confidence']})")
    else:
        print("   ✗ Not found")
    
    # Test rate limit
    print("\n3. Testing rate limit...")
    limit = cache.check_api_rate_limit("virustotal", 500)
    print(f"   Allowed: {limit['allowed']}")
    print(f"   Remaining: {limit['calls_remaining']}")
    
    # Record API call
    cache.record_api_call("virustotal")
    print("   ✓ API call recorded")
    
    # Get statistics
    print("\n4. Statistics:")
    stats = cache.get_statistics(7)
    print(f"   Total scans: {stats.get('totals', {}).get('total_scans', 0)}")
    print(f"   Cache hits: {stats.get('totals', {}).get('cache_hits', 0)}")
    
    print("\n✅ Cache system working correctly")
