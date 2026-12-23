import argparse
import re
from pathlib import Path

PLAYBOOKS_DIR = Path("data/playbooks")

ENRICHMENT_HEADINGS_PATTERN = re.compile(
    r"\n+##\s+(?:Attack Narrative|Indicator Patterns|Investigation Checklist|Containment Actions|Historical Context)\b",
    flags=re.IGNORECASE,
)


def strip_frontmatter_and_appendices(raw: str) -> str:
    """Strip YAML frontmatter blocks and any appended boilerplate sections, keeping original markdown."""
    text = raw.lstrip("\ufeff").strip()

    # Remove one or more leading YAML frontmatter blocks (---\n...\n---)
    frontmatter_block = re.compile(r"^---\s*\n.*?\n---\s*(?:\n+|$)", flags=re.DOTALL)
    while True:
        updated = frontmatter_block.sub("", text, count=1).lstrip()
        if updated == text:
            break
        text = updated

    # Cut off any appended boilerplate sections if present
    match = ENRICHMENT_HEADINGS_PATTERN.search(text)
    if match:
        text = text[: match.start()].strip()

    return text.strip()


def extract_playbook_table_for_llm(raw_or_body: str) -> str:
    """Return the clean original playbook markdown (# Title + table) for the LLM."""
    cleaned = strip_frontmatter_and_appendices(raw_or_body or "")
    if not cleaned:
        return ""

    heading_match = re.search(r"^(#\s+.+)$", cleaned, flags=re.MULTILINE)
    heading = heading_match.group(1).strip() if heading_match else ""

    table_lines: list[str] = []
    in_table = False
    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            table_lines.append(stripped)
            in_table = True
        elif in_table:
            break

    if table_lines:
        table_block = "\n".join(table_lines)
        return f"{heading}\n\n{table_block}" if heading else table_block

    return cleaned


def clean_playbook_file(path: Path) -> bool:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    if not raw.strip():
        return False

    cleaned = strip_frontmatter_and_appendices(raw) + "\n"
    if cleaned == raw:
        return False

    path.write_text(cleaned, encoding="utf-8")
    return True


def main():
    parser = argparse.ArgumentParser(description="Keep original playbook markdown without frontmatter or appended sections.")
    parser.add_argument("--input-dir", default=str(PLAYBOOKS_DIR))
    parser.add_argument("--force", action="store_true", help="Re-check and rewrite cleaned original playbook files")
    args = parser.parse_args()

    pb_dir = Path(args.input_dir)
    if not pb_dir.exists():
        print(f"Missing {pb_dir}")
        return

    files = sorted(pb_dir.glob("*.md"))
    updated = 0
    for f in files:
        if args.force:
            raw = f.read_text(encoding="utf-8", errors="ignore")
            if raw.strip():
                cleaned = strip_frontmatter_and_appendices(raw) + "\n"
                f.write_text(cleaned, encoding="utf-8")
                updated += 1
        elif clean_playbook_file(f):
            updated += 1

    print(f"Processed {len(files)} playbook files in {pb_dir} (updated: {updated})")


if __name__ == "__main__":
    main()
