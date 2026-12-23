import argparse
import json
import os
import re
from pathlib import Path
from urllib.request import Request, urlopen

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

PLAYBOOKS_DIR = Path("data/playbooks")
DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_EMBED_MODEL = "nomic-embed-text:latest"
EMBED_DIM = 768  # nomic-embed-text outputs 768-d vectors

CREATE_TABLE_SQL = text(f"""
    CREATE TABLE IF NOT EXISTS attack_playbooks (
        slug TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        category TEXT,
        priority TEXT,
        mitre_ids TEXT,
        source_file TEXT,
        content TEXT NOT NULL,
        embedding vector({EMBED_DIM})
    );
""")

UPSERT_PLAYBOOK_SQL = text("""
    INSERT INTO attack_playbooks (
        slug, title, category, priority, mitre_ids, source_file, content, embedding
    )
    VALUES (
        :slug, :title, :category, :priority, :mitre_ids, :source_file, :content, CAST(:embedding AS vector)
    )
    ON CONFLICT (slug) DO UPDATE SET
        title = EXCLUDED.title,
        category = EXCLUDED.category,
        priority = EXCLUDED.priority,
        mitre_ids = EXCLUDED.mitre_ids,
        source_file = EXCLUDED.source_file,
        content = EXCLUDED.content,
        embedding = EXCLUDED.embedding
""")


def normalize_mitre_id(raw_id: str) -> str:
    """Normalize T1505001 -> T1505.001 and T1190 -> T1190."""
    token = raw_id.strip().upper()
    m7 = re.fullmatch(r"T(\d{4})(\d{3})", token)
    if m7:
        return f"T{m7.group(1)}.{m7.group(2)}"
    m_dot = re.fullmatch(r"T(\d{4})\.(\d{3})", token)
    if m_dot:
        return f"T{m_dot.group(1)}.{m_dot.group(2)}"
    m4 = re.fullmatch(r"T(\d{4})", token)
    if m4:
        return f"T{m4.group(1)}"
    return token


def extract_mitre_ids(text_content: str, filename: str, include_parent: bool = False) -> list[str]:
    """Extract normalized MITRE IDs from filename, title, and markdown table."""
    sample = f"{filename} {text_content[:2500]}"
    raw_matches = re.findall(r"\bT\d{4}(?:\.\d{3}|\d{3})?\b", sample, flags=re.IGNORECASE)

    normalized: list[str] = []
    seen: set[str] = set()

    for raw in raw_matches:
        norm = normalize_mitre_id(raw)
        if norm and norm not in seen:
            seen.add(norm)
            normalized.append(norm)

        if include_parent and "." in norm:
            parent = norm.split(".", 1)[0]
            if parent not in seen:
                seen.add(parent)
                normalized.append(parent)

    return normalized


def parse_table_columns(text_content: str) -> dict[str, str]:
    cols: dict[str, str] = {}
    for line in text_content.splitlines():
        stripped = line.strip()
        if not (stripped.startswith("|") and stripped.endswith("|")):
            continue
        cells = [c.strip() for c in stripped.strip("|").split("|")]
        if len(cells) < 2:
            continue
        key, val = cells[0], "|".join(cells[1:]).strip()
        if not key or key.lower() in {"column name", "---"} or set(key) <= {"-", ":"}:
            continue
        cols[key.lower()] = re.sub(r"<br\s*/?>", " ", val, flags=re.IGNORECASE).strip()
    return cols


def parse_meta(text_content: str, filename: str, include_parent: bool = False) -> dict:
    cols = parse_table_columns(text_content)

    # First check explicit frontmatter if present; otherwise extract from table/slug/text
    mitre_m = re.search(r"^mitre_ids:\s*\[([^\]]*)\]", text_content, re.M)
    if mitre_m and mitre_m.group(1).strip():
        raw_list = [x.strip() for x in mitre_m.group(1).split(",") if x.strip() and x.strip().upper() != "N/A"]
        mitre_list: list[str] = []
        seen: set[str] = set()
        for item in raw_list:
            norm = normalize_mitre_id(item)
            if norm and norm not in seen:
                seen.add(norm)
                mitre_list.append(norm)
            if include_parent and "." in norm:
                parent = norm.split(".", 1)[0]
                if parent not in seen:
                    seen.add(parent)
                    mitre_list.append(parent)
    else:
        mitre_list = extract_mitre_ids(text_content, filename, include_parent=include_parent)

    cat_m = re.search(r"^category:\s*(.+)$", text_content, re.M)
    tactic = cols.get("mitre tactic") or (cat_m.group(1).strip() if cat_m else "")
    category = tactic if tactic else "General SOC Playbook"

    prio_m = re.search(r"^priority:\s*(.+)$", text_content, re.M)
    priority = prio_m.group(1).strip() if prio_m else "High"

    title_m = re.search(r"^#\s+(.+)$", text_content, re.M)
    title = (
        cols.get("name")
        or (title_m.group(1).strip() if title_m else Path(filename).stem.replace("_", " "))
    )

    return {
        "mitre_ids": ", ".join(mitre_list),
        "category": category,
        "priority": priority,
        "title": title,
        "source_file": filename,
    }


def embed_with_ollama(prompt: str, ollama_url: str, model: str) -> list[float]:
    payload = json.dumps({"model": model, "prompt": prompt}).encode("utf-8")
    req = Request(
        f"{ollama_url.rstrip('/')}/api/embeddings",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    emb = data.get("embedding")
    if not isinstance(emb, list) or not emb:
        raise RuntimeError(f"Empty embedding returned from Ollama ({model})")
    return emb


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", default=str(PLAYBOOKS_DIR))
    parser.add_argument("--model", default=os.environ.get("OLLAMA_EMBED_MODEL", DEFAULT_EMBED_MODEL))
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_BASE_URL", DEFAULT_OLLAMA_URL))
    parser.add_argument("--limit", type=int, default=0, help="Optional cap for quick smoke test (0 = all)")
    parser.add_argument("--include-parent", action="store_true", help="Also store parent TXXXX IDs alongside TXXXX.YYY")
    args = parser.parse_args()

    load_dotenv()
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        raise SystemExit("DATABASE_URL is not set in .env")

    pb_dir = Path(args.input_dir)
    files = sorted(pb_dir.glob("*.md"))
    if args.limit > 0:
        files = files[: args.limit]
    if not files:
        raise SystemExit(f"No .md playbook files found in {pb_dir}")

    print(f"Playbooks to process : {len(files)}")
    print(f"Embed model          : {args.model} ({args.ollama_url})")

    engine = create_engine(database_url)
    with engine.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector;"))
        conn.execute(CREATE_TABLE_SQL)

        for idx, path in enumerate(files, 1):
            content = path.read_text(encoding="utf-8", errors="ignore")
            meta = parse_meta(content, path.name, include_parent=args.include_parent)
            emb_input = (
                f"{meta['title']}\nMITRE: {meta['mitre_ids']}\n"
                f"Category: {meta['category']}\n{content[:3500]}"
            )
            vec = embed_with_ollama(emb_input, args.ollama_url, args.model)
            vec_literal = "[" + ",".join(f"{x:.8f}" for x in vec) + "]"

            conn.execute(
                UPSERT_PLAYBOOK_SQL,
                {
                    "slug": path.stem,
                    "title": meta["title"],
                    "category": meta["category"],
                    "priority": meta["priority"],
                    "mitre_ids": meta["mitre_ids"],
                    "source_file": meta["source_file"],
                    "content": content,
                    "embedding": vec_literal,
                },
            )
            if idx % 50 == 0 or idx == len(files):
                print(f"Progress: {idx}/{len(files)} playbooks")

        total_count = conn.execute(text("SELECT COUNT(*) FROM attack_playbooks")).scalar_one()

    print(f"Total playbooks in DB: {total_count}")


if __name__ == "__main__":
    main()
