"""Append-only, hash-chained local operational memory."""
from __future__ import annotations
import asyncio, hashlib, json, re, sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from uuid import uuid4

MAX_BYTES = 65536
ZERO = "0" * 64

class MemoryIntegrityError(RuntimeError):
    """Raised when stored operational memory fails hash-chain verification."""


@dataclass(frozen=True, slots=True)
class OperationalMemoryEntry:
    memory_id: str
    case_id: str
    task_id: str
    principal_id: str
    source: str
    content: str
    metadata: dict[str, object]
    created_at: datetime
    previous_digest: str
    digest: str

class SQLiteOperationalMemoryStore:
    """Local case history; not a training dataset or authorization boundary."""
    def __init__(self, path: str | Path, *, timeout_seconds: float = 5.0):
        if not isinstance(timeout_seconds, (int,float)) or isinstance(timeout_seconds,bool) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.path=Path(path).expanduser()
        self.path.parent.mkdir(parents=True,exist_ok=True)
        self._lock=RLock()
        self._closed=False
        self._db=sqlite3.connect(self.path,timeout=float(timeout_seconds),isolation_level=None,check_same_thread=False)
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._db.execute("PRAGMA busy_timeout=5000")
            self._db.execute("""CREATE TABLE IF NOT EXISTS operational_memory (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                memory_id TEXT NOT NULL UNIQUE, case_id TEXT NOT NULL, task_id TEXT NOT NULL,
                principal_id TEXT NOT NULL, source TEXT NOT NULL, content TEXT NOT NULL,
                metadata TEXT NOT NULL, created_at TEXT NOT NULL,
                previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE)""")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_memory_case ON operational_memory(case_id,sequence)")
            self._db.execute("CREATE INDEX IF NOT EXISTS idx_memory_task ON operational_memory(task_id,sequence)")
            if self.path.exists() and self.path.stat().st_mode & 0o777 != 0o600:
                try: self.path.chmod(0o600)
                except OSError: pass
        except Exception:
            self._db.close()
            self._closed=True
            raise

    def _ensure_open(self):
        if self._closed: raise RuntimeError("operational memory store is closed")

    @staticmethod
    def _canonical(value):
        return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)

    @classmethod
    def _hash(cls, record):
        return hashlib.sha256(b"axyron-operational-memory-v1\0"+cls._canonical(record).encode("utf-8")).hexdigest()

    async def append(self, *, case_id, task_id, principal_id, source, content, metadata=None):
        for name,value in (("case_id",case_id),("task_id",task_id),("principal_id",principal_id),("source",source),("content",content)):
            if not isinstance(value,str) or not value.strip(): raise ValueError(f"{name} must be a non-empty string")
        if metadata is None: metadata={}
        if not isinstance(metadata,dict): raise TypeError("metadata must be a dictionary")
        try:
            meta=self._canonical(metadata)
            size=len(content.encode("utf-8"))+len(meta.encode("utf-8"))
        except (TypeError,ValueError,UnicodeEncodeError) as exc:
            raise ValueError("metadata must contain finite JSON-compatible values") from exc
        if size>MAX_BYTES: raise ValueError("operational memory entry exceeds 65536 bytes")
        return await asyncio.to_thread(self._append_sync,str(uuid4()),case_id,task_id,principal_id,source,content,meta,datetime.now(timezone.utc))

    def _append_sync(self,mid,cid,tid,pid,source,content,meta,created):
        with self._lock:
            self._ensure_open()
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row=self._db.execute("SELECT digest FROM operational_memory ORDER BY sequence DESC LIMIT 1").fetchone()
                previous=row[0] if row else ZERO
                record={"memory_id":mid,"case_id":cid,"task_id":tid,"principal_id":pid,"source":source,
                        "content":content,"metadata":json.loads(meta),"created_at":created.isoformat(),"previous_digest":previous}
                digest=self._hash(record)
                self._db.execute("""INSERT INTO operational_memory
                    (memory_id,case_id,task_id,principal_id,source,content,metadata,created_at,previous_digest,digest)
                    VALUES(?,?,?,?,?,?,?,?,?,?)""",(mid,cid,tid,pid,source,content,meta,created.isoformat(),previous,digest))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return OperationalMemoryEntry(mid,cid,tid,pid,source,content,json.loads(meta),created,previous,digest)

    async def list_for_case(self,case_id,*,principal_id,limit=100):
        """Return case history only for the authenticated principal's scope."""
        return await self._list("case_id",case_id,principal_id,limit)

    async def list_for_task(self,task_id,*,principal_id,limit=100):
        """Return task history only for the authenticated principal's scope."""
        return await self._list("task_id",task_id,principal_id,limit)

    async def search(self,query,*,principal_id,case_id=None,task_id=None,limit=20):
        """Deterministic substring retrieval, always constrained to one principal."""
        if not isinstance(query,str) or not query.strip() or len(query)>512:
            raise ValueError("query must contain 1..512 characters")
        if not isinstance(principal_id,str) or not principal_id.strip():
            raise ValueError("principal_id must be non-empty")
        for name,value in (("case_id",case_id),("task_id",task_id)):
            if value is not None and (not isinstance(value,str) or not value.strip()):
                raise ValueError(f"{name} must be non-empty when supplied")
        if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=100:
            raise ValueError("limit must be 1..100")
        rows=await asyncio.to_thread(self._search_sync,query,principal_id,case_id,task_id,limit)
        return [OperationalMemoryEntry(r[0],r[1],r[2],r[3],r[4],r[5],json.loads(r[6]),datetime.fromisoformat(r[7]),r[8],r[9]) for r in rows]

    async def search_ranked(self, query, *, principal_id, case_id=None, task_id=None, exclude_task_id=None, limit=20, candidate_limit=500, require_integrity=True):
        """Return principal-scoped lexical matches ranked by deterministic term overlap."""
        if not isinstance(query,str) or not query.strip() or len(query)>512:
            raise ValueError("query must contain 1..512 characters")
        if not isinstance(principal_id,str) or not principal_id.strip():
            raise ValueError("principal_id must be non-empty")
        for name,value in (("case_id",case_id),("task_id",task_id),("exclude_task_id",exclude_task_id)):
            if value is not None and (not isinstance(value,str) or not value.strip()):
                raise ValueError(f"{name} must be non-empty when supplied")
        if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=100:
            raise ValueError("limit must be 1..100")
        if not isinstance(candidate_limit,int) or isinstance(candidate_limit,bool) or not 1<=candidate_limit<=2000:
            raise ValueError("candidate_limit must be 1..2000")
        if not isinstance(require_integrity,bool):
            raise ValueError("require_integrity must be a boolean")
        terms=list(dict.fromkeys(re.findall(r"[a-z0-9]{3,}",query.lower())))[:16]
        if not terms:
            if require_integrity and not await self.verify():
                raise MemoryIntegrityError("operational memory hash chain verification failed")
            return []
        rows=await asyncio.to_thread(self._search_ranked_sync,query.lower(),terms,principal_id,case_id,task_id,exclude_task_id,candidate_limit,require_integrity)
        def score(row):
            content=row[5].lower()
            matched=sum(1 for term in terms if term in content)
            phrase=1 if query.strip().lower() in content else 0
            return (phrase,matched)
        ranked=sorted(rows,key=lambda row:(score(row),row[10]),reverse=True)[:limit]
        entries=[OperationalMemoryEntry(r[0],r[1],r[2],r[3],r[4],r[5],json.loads(r[6]),datetime.fromisoformat(r[7]),r[8],r[9]) for r in ranked]
        return entries

    def _search_ranked_sync(self,query,terms,principal_id,case_id,task_id,exclude_task_id,candidate_limit,require_integrity):
        clauses=["principal_id=?","(instr(lower(content),lower(?))>0 OR "+" OR ".join("instr(lower(content),?)>0" for _ in terms)+")"]
        params=[principal_id,query,*terms]
        if case_id is not None:
            clauses.append("case_id=?"); params.append(case_id)
        if task_id is not None:
            clauses.append("task_id=?"); params.append(task_id)
        if exclude_task_id is not None:
            clauses.append("task_id<>?"); params.append(exclude_task_id)
        params.append(candidate_limit)
        sql=("SELECT memory_id,case_id,task_id,principal_id,source,content,metadata,created_at,previous_digest,digest,sequence "
             "FROM operational_memory WHERE "+" AND ".join(clauses)+" ORDER BY sequence DESC LIMIT ?")
        with self._lock:
            self._ensure_open()
            if require_integrity:
                self._db.execute("BEGIN")
                try:
                    if not self._verify_chain_locked():
                        raise MemoryIntegrityError("operational memory hash chain verification failed")
                    rows=self._db.execute(sql,params).fetchall()
                    self._db.execute("COMMIT")
                    return rows
                except BaseException:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise
            return self._db.execute(sql,params).fetchall()

    async def _list(self,column,value,principal_id,limit):
        if column not in ("case_id","task_id"): raise ValueError("unsupported scope")
        if not isinstance(value,str) or not value.strip(): raise ValueError(f"{column} must be non-empty")
        if not isinstance(principal_id,str) or not principal_id.strip(): raise ValueError("principal_id must be non-empty")
        if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=1000: raise ValueError("limit must be 1..1000")
        rows=await asyncio.to_thread(self._list_sync,column,value,principal_id,limit)
        return [OperationalMemoryEntry(r[0],r[1],r[2],r[3],r[4],r[5],json.loads(r[6]),datetime.fromisoformat(r[7]),r[8],r[9]) for r in rows]

    def _list_sync(self,column,value,principal_id,limit):
        with self._lock:
            self._ensure_open()
            return self._db.execute(f"SELECT memory_id,case_id,task_id,principal_id,source,content,metadata,created_at,previous_digest,digest FROM operational_memory WHERE {column}=? AND principal_id=? ORDER BY sequence DESC LIMIT ?",(value,principal_id,limit)).fetchall()[::-1]

    def _search_sync(self,query,principal_id,case_id,task_id,limit):
        clauses=["principal_id=?","instr(lower(content),lower(?))>0"]
        params=[principal_id,query]
        if case_id is not None:
            clauses.append("case_id=?"); params.append(case_id)
        if task_id is not None:
            clauses.append("task_id=?"); params.append(task_id)
        params.append(limit)
        sql=("SELECT memory_id,case_id,task_id,principal_id,source,content,metadata,created_at,previous_digest,digest "
             "FROM operational_memory WHERE "+" AND ".join(clauses)+" ORDER BY sequence DESC LIMIT ?")
        with self._lock:
            self._ensure_open()
            return self._db.execute(sql,params).fetchall()[::-1]

    async def verify(self):
        return await asyncio.to_thread(self._verify_sync)

    def _verify_sync(self):
        with self._lock:
            self._ensure_open()
            return self._verify_chain_locked()

    def _verify_chain_locked(self):
        """Verify a consistent SQLite read snapshot; caller holds the store lock."""
        rows=self._db.execute("SELECT memory_id,case_id,task_id,principal_id,source,content,metadata,created_at,previous_digest,digest FROM operational_memory ORDER BY sequence").fetchall()
        previous=ZERO
        for r in rows:
            if r[8]!=previous: return False
            try:
                record={"memory_id":r[0],"case_id":r[1],"task_id":r[2],"principal_id":r[3],"source":r[4],
                        "content":r[5],"metadata":json.loads(r[6]),"created_at":r[7],"previous_digest":r[8]}
                expected=self._hash(record)
            except (TypeError,ValueError,json.JSONDecodeError): return False
            if expected!=r[9]: return False
            previous=r[9]
        return True

    async def close(self):
        await asyncio.to_thread(self._close_sync)

    def _close_sync(self):
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed=True
