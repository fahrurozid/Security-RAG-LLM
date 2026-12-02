from __future__ import annotations

import hashlib
import os
from pathlib import Path

import httpx
import psycopg
import yaml

PG_DSN = os.getenv(
    "DATABASE_URL",
    "postgresql://raguser:socrag123@localhost:5433/cyber_rag",
).replace("postgresql+psycopg://", "postgresql://")
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text:latest")
PLAYBOOK_PATH = Path(__file__).resolve().parent.parent / "data" / "triage_playbooks.yaml"


def embed_text(client: httpx.Client, text: str) -> list[float]:
    resp = client.post(
        f"{OLLAMA_URL}/api/embed",
        json={"model": EMBED_MODEL, "input": f"search_document: {text}"},
        timeout=60.0,
    )
    resp.raise_for_status()
    return resp.json()["embeddings"][0]


def main() -> None:
    payload = yaml.safe_load(PLAYBOOK_PATH.read_text(encoding="utf-8"))
    playbooks = payload.get("playbooks", [])
    if not playbooks:
        raise RuntimeError(f"No playbooks found in {PLAYBOOK_PATH}")

    with httpx.Client() as client, psycopg.connect(PG_DSN) as conn:
        with conn.cursor() as cur:
            for pb in playbooks:
                ext_id = pb["external_id"]
                category = pb["category"]
                name = pb["name"]
                desc = pb["description"].strip()
                content_text = f"category={category} {pb['keywords']}".strip()
                stix_id = f"triage-playbook--{ext_id.lower()}"

                cur.execute(
                    """
                    SELECT id FROM knowledge_items
                    WHERE framework = 'triage_playbook' AND external_id = %s
                    """,
                    (ext_id,),
                )
                row = cur.fetchone()
                if row:
                    item_id = row[0]
                    cur.execute(
                        """
                        UPDATE knowledge_items
                        SET name = %s, description = %s, content_text = %s,
                            data_type = %s, source_version = %s
                        WHERE id = %s
                        """,
                        (name, desc, content_text, category, "soc-triage-v1", item_id),
                    )
                else:
                    cur.execute(
                        """
                        INSERT INTO knowledge_items
                            (framework, external_id, stix_id, name, description, content_text, data_type, source_version)
                        VALUES
                            ('triage_playbook', %s, %s, %s, %s, %s, %s, %s)
                        RETURNING id
                        """,
                        (ext_id, stix_id, name, desc, content_text, category, "soc-triage-v1"),
                    )
                    item_id = cur.fetchone()[0]

                doc_text = f"{name}\n{content_text}\n{desc}"
                content_hash = hashlib.sha256(doc_text.encode("utf-8")).hexdigest()
                vec = embed_text(client, doc_text)
                vec_str = "[" + ",".join(f"{x:.8f}" for x in vec) + "]"

                cur.execute(
                    """
                    INSERT INTO knowledge_embeddings (knowledge_item_id, model, embedding, content_hash)
                    VALUES (%s, %s, %s::vector, %s)
                    ON CONFLICT (knowledge_item_id, model)
                    DO UPDATE SET
                        embedding = EXCLUDED.embedding,
                        content_hash = EXCLUDED.content_hash
                    """,
                    (item_id, EMBED_MODEL, vec_str, content_hash),
                )
                print(f"Upserted {ext_id} ({category}) -> item_id={item_id}")

        conn.commit()
    print(f"Done. Ingested {len(playbooks)} triage playbooks.")


if __name__ == "__main__":
    main()
