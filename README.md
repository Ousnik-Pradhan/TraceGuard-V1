# TraceGuard V1 (Local CLI Prototype)

TraceGuard is a lightweight, locally operated document leak attribution tool designed to help identify the potential source of leaked confidential text documents.

It generates uniquely fingerprinted copies of a document for individual recipients by embedding recipient-specific patterns through whitespace variations. When a document leak occurs, TraceGuard analyses the leaked text and compares its fingerprint against stored recipient records to identify a potential match..

> **Prototype warning:** This is an experimental whitespace fingerprint demonstration, not production-grade leak attribution or a security product. A fingerprint match is an investigative lead, not proof of who disclosed a document.

## Features

- Runs locally; no account, server, API key, or paid service required.
- Interactive CLI menu.
- Generates a unique recipient ID and a TXT copy for each recipient.
- Stores the private recipient-to-fingerprint mapping in `recipient_mapping.csv`.
- Investigates a leaked TXT file and produces a report.
- Uses only the Python standard library.

## Requirements

- Python 3.9 or newer.
- No third-party Python packages.

## Quick start

1. Download or clone this repository.
2. Put your original `.txt` document in the same folder as `traceguard.py`.
3. Open a terminal in that folder.
4. Run:

```bash
python traceguard.py
```

On some systems, use `python3 traceguard.py`.

Choose option `1` to generate recipient-specific copies. You can enter names manually or import a CSV list. The files are saved in `Generated/`.

### Importing recipients from CSV

Use `senders_sample.csv` as the template. Your CSV must have a header named `name` (or `recipient_name`) and one recipient per row:

```csv
name
Rahul Sharma
Amit Das
Priya Sen
```

Save your own list as `senders.csv` in the project folder. When generating documents, choose **Import names from a CSV file** and enter `senders.csv`. Blank name rows are skipped. The input CSV is not modified.

TraceGuard saves the private recipient-to-fingerprint mapping separately as `recipient_mapping.csv`. Keep that file confidential.

To investigate a suspected leak, put the leaked `.txt` file in `Leaked/`, run the script again, and choose option `2`.

## Project layout

```text
your-project/
├── traceguard.py
├── your_original_document.txt
├── senders_sample.csv     # Example input recipient list
├── recipient_mapping.csv  # PRIVATE: contains names and fingerprints
├── project.json
├── Generated/
├── Leaked/
└── Reports/
```

## Important limitations

- **TXT only in V1.** DOCX and PDF support are not implemented yet.
- The prototype encodes bits using one or two ordinary ASCII spaces at selected word boundaries.
- If a document is copied through software that collapses repeated spaces, rewrapped, reformatted, converted to PDF, printed/scanned, or processed with OCR, the fingerprint may be damaged or lost.
- The current prototype checks the first fingerprint-length eligible space gaps. It is intended for controlled tests using the generated TXT file, not arbitrary transformed leaks.
- Very short documents may not contain enough word gaps for a useful fingerprint.
- `recipient_mapping.csv` is sensitive. Restrict access, back it up securely, and never distribute it with recipient copies.
- Do not use this prototype as the sole basis for disciplinary, legal, or employment decisions.

## Suggested test

1. Create a TXT file with at least 100–150 words.
2. Generate copies for two or three test recipients.
3. Copy one generated file into `Leaked/` without changing its whitespace.
4. Run TraceGuard and investigate it.
5. Repeat after editing or copying the text to observe how formatting changes affect detection.

## GitHub publishing

Create a new empty GitHub repository, then from this project folder run:

```bash
git init
git add traceguard.py README.md .gitignore
git commit -m "Initial TraceGuard V1 local CLI"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/traceguard-v1.git
git push -u origin main
```

Do not commit real company documents, generated recipient copies, `recipient_mapping.csv`, investigation reports, or private project metadata.

## Roadmap

- DOCX support.
- PDF support and transformation-resilient watermarking.
- Stronger fingerprint extraction and partial-document matching.
- GUI version.
- Optional cloud-based project management and controlled distribution.
