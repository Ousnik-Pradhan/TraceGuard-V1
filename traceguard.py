#!/usr/bin/env python3
"""
TraceGuard V1 — local TXT document fingerprinting prototype.

Important limitations:
- V1 supports plain-text (.txt) files only.
- Fingerprints use one-vs-two ASCII spaces at selected word boundaries.
- Reformatting, copy/paste, messaging apps, OCR, or whitespace normalization can
  destroy the fingerprint. A match is an investigative lead, not proof.
- Keep recipients.csv private: it contains the recipient-to-fingerprint mapping.
"""

from __future__ import annotations

import csv
import hashlib
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

APP_NAME = "TraceGuard"
VERSION = "1.0.0"
MANIFEST_NAME = "recipient_mapping.csv"
PROJECT_INFO_NAME = "project.json"
GENERATED_DIR = "Generated"
LEAKED_DIR = "Leaked"
REPORTS_DIR = "Reports"
SUPPORTED_SUFFIXES = {".txt"}
MIN_FINGERPRINT_BITS = 48
MAX_FINGERPRINT_BITS = 256


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def read_text_file(path: Path) -> str:
    # utf-8-sig handles UTF-8 files saved with a BOM.
    return path.read_text(encoding="utf-8-sig")


def write_text_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def ensure_project_layout(root: Path) -> None:
    for folder in (GENERATED_DIR, LEAKED_DIR, REPORTS_DIR):
        (root / folder).mkdir(exist_ok=True)


def choose_source_file(root: Path) -> Path:
    candidates = [
        p for p in root.iterdir()
        if p.is_file()
        and p.suffix.lower() in SUPPORTED_SUFFIXES
        and p.name.lower() not in {"traceguard.txt"}
    ]
    if not candidates:
        raise FileNotFoundError(
            "No .txt source document found. Put your original .txt file "
            "in this folder and run TraceGuard again."
        )

    if len(candidates) == 1:
        return candidates[0]

    print("\nTXT files found:")
    for i, path in enumerate(candidates, 1):
        print(f"  {i}. {path.name}")
    while True:
        choice = input("Choose the original document number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            return candidates[int(choice) - 1]
        print("Please enter one of the listed numbers.")


def ask_int(prompt: str, minimum: int, maximum: int) -> int:
    while True:
        raw = input(prompt).strip()
        try:
            value = int(raw)
            if minimum <= value <= maximum:
                return value
        except ValueError:
            pass
        print(f"Enter a whole number between {minimum} and {maximum}.")


def ask_nonempty(prompt: str) -> str:
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("This field cannot be empty.")


def extract_space_gaps(text: str) -> list[int]:
    """Return character positions of ordinary single-space gaps between tokens."""
    return [
        i for i, char in enumerate(text)
        if char == " "
        and i > 0
        and i + 1 < len(text)
        and not text[i - 1].isspace()
        and not text[i + 1].isspace()
    ]


def has_preexisting_double_word_spaces(text: str) -> bool:
    """Detect existing runs of 2+ ordinary spaces between words.

    V1 uses one vs. two spaces to encode bits, so pre-existing double spaces
    between words would make decoding ambiguous.
    """
    i = 0
    while i < len(text):
        if text[i] == " ":
            start = i
            while i < len(text) and text[i] == " ":
                i += 1
            if (
                i - start >= 2
                and start > 0
                and i < len(text)
                and not text[start - 1].isspace()
                and not text[i].isspace()
            ):
                return True
        else:
            i += 1
    return False


def load_sender_names_from_csv(root: Path) -> list[str]:
    """Load recipient names from a CSV containing a 'name' or 'recipient_name' column."""
    csv_name = ask_nonempty("CSV filename (e.g. senders.csv): ")
    csv_path = (root / csv_name).resolve()
    if csv_path.parent != root.resolve():
        raise ValueError("For safety, keep the sender-list CSV inside the project folder.")
    if not csv_path.is_file() or csv_path.suffix.lower() != ".csv":
        raise FileNotFoundError(f"CSV file not found: {csv_name}")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError("The CSV appears to be empty or has no header row.")

        normalized = {field.strip().lower(): field for field in reader.fieldnames if field}
        name_column = normalized.get("name") or normalized.get("recipient_name")
        if not name_column:
            raise ValueError(
                "CSV must contain a column named 'name' or 'recipient_name'. "
                "See senders_sample.csv."
            )

        names = []
        for row_number, row in enumerate(reader, start=2):
            name = (row.get(name_column) or "").strip()
            if name:
                names.append(name)
            else:
                print(f"  Skipping row {row_number}: blank recipient name.")

    if not names:
        raise ValueError("No recipient names were found in the CSV.")
    return names


def collect_recipient_names(root: Path) -> list[str]:
    """Let the user type names or import them from a CSV file."""
    print("\nHow would you like to add recipients?")
    print("1. Enter names manually")
    print("2. Import names from a CSV file")
    while True:
        choice = input("Choose 1 or 2: ").strip()
        if choice == "1":
            count = ask_int("How many recipients? ", 1, 500)
            return [
                ask_nonempty(f"Recipient {index + 1} name: ")
                for index in range(count)
            ]
        if choice == "2":
            names = load_sender_names_from_csv(root)
            print(f"Loaded {len(names)} recipient(s) from CSV.")
            for name in names:
                print(f"  - {name}")
            confirm = input("Use these recipients? (Y/n): ").strip().lower()
            if confirm in ("", "y", "yes"):
                if len(names) > 500:
                    raise ValueError("V1 supports a maximum of 500 recipients per batch.")
                return names
            print("CSV import cancelled. Choose another method.")
        else:
            print("Please choose 1 or 2.")


def make_fingerprint(length: int) -> str:
    # Cryptographically strong random bits; stored only in the private CSV.
    return "".join(secrets.choice("01") for _ in range(length))


def embed_fingerprint(text: str, fingerprint: str, positions: list[int]) -> str:
    """
    Encode 0 as one ordinary space and 1 as two ordinary spaces.
    Insertions are applied from right to left to keep positions stable.
    """
    if len(positions) != len(fingerprint):
        raise ValueError("Fingerprint length does not match selected positions.")

    output = text
    for bit, position in reversed(list(zip(fingerprint, positions))):
        if bit == "1":
            output = output[:position + 1] + " " + output[position + 1:]
    return output


def read_fingerprint_from_text(text: str, positions: list[int]) -> Optional[str]:
    """
    Recover bits at the original selected word-gap positions.
    Positions refer to the original text. Earlier inserted extra spaces shift
    later positions, so we walk the text and count one/two-space token gaps.
    This prototype uses a sequential gap stream, not absolute character offsets.
    """
    gaps = []
    i = 0
    while i < len(text):
        if text[i] == " ":
            start = i
            while i < len(text) and text[i] == " ":
                i += 1
            count = i - start
            if count in (1, 2):
                # Only accept spaces between non-whitespace characters.
                if start > 0 and i < len(text) and not text[start - 1].isspace() and not text[i].isspace():
                    gaps.append("0" if count == 1 else "1")
        else:
            i += 1

    if len(gaps) < len(positions):
        return None
    return "".join(gaps[:len(positions)])


def generate_documents(root: Path) -> None:
    source = choose_source_file(root)
    original = read_text_file(source)
    positions = extract_space_gaps(original)

    # Existing double spaces between words would be ambiguous with encoded bits.
    if has_preexisting_double_word_spaces(original):
        print(
            "\nThis TXT file already contains consecutive spaces between words. "
            "For V1, replace those with single spaces in the original and try again."
        )
        return

    if len(positions) < MIN_FINGERPRINT_BITS:
        print(
            f"\nThis document has only {len(positions)} usable word gaps. "
            f"At least {MIN_FINGERPRINT_BITS} are required for this prototype."
        )
        print("Use a longer document with more words, or wait for a future version.")
        return

    bit_count = min(128, len(positions), MAX_FINGERPRINT_BITS)
    selected_positions = positions[:bit_count]

    print(f"\nOriginal document: {source.name}")
    print(f"Usable word gaps: {len(positions)}")
    print(f"Fingerprint length: {bit_count} bits")

    names = collect_recipient_names(root)

    ensure_project_layout(root)
    csv_path = root / MANIFEST_NAME
    if csv_path.exists():
        confirm = input(
            f"\n{MANIFEST_NAME} already exists. Add a new batch to this project? (y/N): "
        ).strip().lower()
        if confirm != "y":
            print("Cancelled. Existing project data was not changed.")
            return
        existing = load_manifest(csv_path)
        if existing:
            previous_hash = existing[0].get("source_sha256", "")
            if previous_hash and previous_hash != sha256_text(original):
                print(
                    "\nThis project already contains fingerprints for a different "
                    "original document. Create a separate folder for each source document."
                )
                return
    else:
        existing = []

    existing_ids = {row["recipient_id"] for row in existing}
    existing_names = {row["output_filename"] for row in existing}
    rows = list(existing)

    for name in names:
        while True:
            recipient_id = secrets.token_hex(4).upper()
            if recipient_id not in existing_ids:
                break
        fingerprint = make_fingerprint(bit_count)
        output_name = f"{safe_filename(name)}_{recipient_id}.txt"
        while output_name in existing_names:
            recipient_id = secrets.token_hex(4).upper()
            output_name = f"{safe_filename(name)}_{recipient_id}.txt"

        marked = embed_fingerprint(original, fingerprint, selected_positions)
        output_path = root / GENERATED_DIR / output_name
        write_text_file(output_path, marked)

        rows.append({
            "recipient_id": recipient_id,
            "recipient_name": name,
            "source_filename": source.name,
            "output_filename": output_name,
            "fingerprint": fingerprint,
            "fingerprint_bits": str(bit_count),
            "created_at": now_iso(),
            "source_sha256": sha256_text(original),
        })
        existing_ids.add(recipient_id)
        existing_names.add(output_name)
        print(f"  Generated: {output_path.relative_to(root)}")

    save_manifest(csv_path, rows)
    save_project_info(root, source, original, bit_count)
    print(f"\nDone. Generated {len(names)} recipient-specific file(s).")
    print(f"Private recipient mapping: {MANIFEST_NAME}")
    print("Keep that CSV secure and do not share it with recipients.")


def safe_filename(name: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in name.strip())
    cleaned = cleaned.strip("_")
    return (cleaned[:50] or "recipient")


def load_manifest(path: Path) -> list[dict]:
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def save_manifest(path: Path, rows: list[dict]) -> None:
    fields = [
        "recipient_id", "recipient_name", "source_filename", "output_filename",
        "fingerprint", "fingerprint_bits", "created_at", "source_sha256"
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def save_project_info(root: Path, source: Path, original: str, bit_count: int) -> None:
    path = root / PROJECT_INFO_NAME
    info = {
        "application": APP_NAME,
        "version": VERSION,
        "source_filename": source.name,
        "source_sha256": sha256_text(original),
        "fingerprint_method": "one-or-two-ASCII-spaces",
        "fingerprint_bits": bit_count,
        "created_or_updated_at": now_iso(),
        "supported_format": "TXT only",
    }
    path.write_text(json.dumps(info, indent=2), encoding="utf-8")


def find_leaked_file(root: Path) -> Path:
    candidates = [
        p for p in (root / LEAKED_DIR).iterdir()
        if p.is_file() and p.suffix.lower() == ".txt"
    ]
    if not candidates:
        candidates = [
            p for p in root.iterdir()
            if p.is_file()
            and p.suffix.lower() == ".txt"
            and p.name.lower() not in {"traceguard.py"}
        ]
    if not candidates:
        raise FileNotFoundError(
            "No leaked .txt file found. Put the leaked file in the Leaked folder."
        )
    if len(candidates) == 1:
        return candidates[0]
    print("\nLeaked TXT files found:")
    for i, path in enumerate(candidates, 1):
        print(f"  {i}. {path.name}")
    while True:
        choice = input("Choose the leaked file number: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            return candidates[int(choice) - 1]
        print("Please enter one of the listed numbers.")


def investigate(root: Path) -> None:
    csv_path = root / MANIFEST_NAME
    if not csv_path.exists():
        print(f"\nCannot investigate: {MANIFEST_NAME} was not found.")
        print("Generate recipient documents in this project first.")
        return

    ensure_project_layout(root)
    leaked_path = find_leaked_file(root)
    leaked_text = read_text_file(leaked_path)
    rows = load_manifest(csv_path)

    if not rows:
        print("The recipient mapping is empty.")
        return

    candidates = []

    for row in rows:
        try:
            bits = int(row["fingerprint_bits"])
            expected = row["fingerprint"]
            if len(expected) != bits:
                continue
            # Recover the first `bits` one/two-space choices from the leaked file.
            recovered = recover_gap_bits(leaked_text, bits)
            if recovered is None:
                continue
            matches = sum(a == b for a, b in zip(expected, recovered))
            confidence = matches / bits
            candidates.append((confidence, matches, bits, row))
        except (KeyError, ValueError):
            continue

    if not candidates:
        print("\nNo usable fingerprint could be extracted.")
        print("The document may have been reformatted or its spaces normalized.")
        return

    candidates.sort(key=lambda item: item[0], reverse=True)
    confidence, matches, bits, best = candidates[0]
    second = candidates[1][0] if len(candidates) > 1 else 0.0

    report_lines = [
        "TRACEGUARD INVESTIGATION REPORT",
        f"Generated: {now_iso()}",
        f"Leaked file: {leaked_path.name}",
        "",
    ]

    # Require both a strong match and separation from the next-best candidate.
    is_strong = confidence >= 0.90 and (confidence - second >= 0.05 or len(candidates) == 1)
    if is_strong:
        report_lines += [
            "RESULT: STRONG FINGERPRINT MATCH",
            f"Recipient name: {best['recipient_name']}",
            f"Recipient ID: {best['recipient_id']}",
            f"Matched bits: {matches}/{bits}",
            f"Match score: {confidence:.1%}",
            "",
            "Interpretation: This file strongly matches the fingerprint assigned",
            "to this recipient. This is an investigative lead, not proof that",
            "the recipient personally disclosed the document.",
        ]
        print("\n" + "\n".join(report_lines))
    else:
        report_lines += [
            "RESULT: INCONCLUSIVE",
            f"Best candidate: {best['recipient_name']} ({best['recipient_id']})",
            f"Matched bits: {matches}/{bits}",
            f"Match score: {confidence:.1%}",
            f"Second-best score: {second:.1%}",
            "",
            "No reliable attribution is made. The file may have been altered,",
            "or the available fingerprint evidence may be insufficient.",
        ]
        print("\n" + "\n".join(report_lines))

    report_path = root / REPORTS_DIR / f"investigation_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    write_text_file(report_path, "\n".join(report_lines) + "\n")
    print(f"\nReport saved to: {report_path.relative_to(root)}")


def recover_gap_bits(text: str, count: int) -> Optional[str]:
    """Read first `count` eligible gaps, mapping 1 space -> 0 and 2 -> 1."""
    result = []
    i = 0
    while i < len(text) and len(result) < count:
        if text[i] == " ":
            start = i
            while i < len(text) and text[i] == " ":
                i += 1
            run_length = i - start
            if (
                run_length in (1, 2)
                and start > 0
                and i < len(text)
                and not text[start - 1].isspace()
                and not text[i].isspace()
            ):
                result.append("0" if run_length == 1 else "1")
        else:
            i += 1
    return "".join(result) if len(result) == count else None


def view_recipients(root: Path) -> None:
    path = root / MANIFEST_NAME
    if not path.exists():
        print("\nNo recipient records found. Generate documents first.")
        return
    rows = load_manifest(path)
    if not rows:
        print("\nNo recipient records found.")
        return
    print("\nRecipient records:")
    for row in rows:
        print(f"  {row['recipient_name']}  |  ID: {row['recipient_id']}  |  {row['output_filename']}")
    print("\nDo not share recipients.csv; it contains confidential attribution data.")


def main() -> int:
    root = Path(__file__).resolve().parent
    ensure_project_layout(root)

    while True:
        print(f"\n{'=' * 42}")
        print(f"  {APP_NAME}  |  Local CLI v{VERSION}")
        print(f"{'=' * 42}")
        print("1. Generate recipient-specific TXT documents")
        print("2. Investigate a leaked TXT document")
        print("3. View recipient records")
        print("4. Exit")
        choice = input("\nChoose an option: ").strip()

        try:
            if choice == "1":
                generate_documents(root)
            elif choice == "2":
                investigate(root)
            elif choice == "3":
                view_recipients(root)
            elif choice == "4":
                print("Goodbye.")
                return 0
            else:
                print("Please choose 1, 2, 3 or 4.")
        except (OSError, UnicodeError, ValueError) as exc:
            print(f"\nError: {exc}")
        input("\nPress Enter to return to the menu...")


if __name__ == "__main__":
    raise SystemExit(main())
