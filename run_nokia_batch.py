import csv
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from datetime import datetime

ROOT = Path(__file__).resolve().parent
ROUTEUR = ROOT / "routeur"
INPUT_DIR = ROOT / "02_adapted"

OUTPUT_DIR = ROOT / "nokia_batch_results" / datetime.now().strftime(
    "%Y%m%d_%H%M%S"
)

BENCHMARK = "DISA_NOKIA_SR_OS_25X_V1R1"

if not INPUT_DIR.is_dir():
    sys.exit(f"Dossier introuvable : {INPUT_DIR}")

configs = sorted(INPUT_DIR.glob("*.json"))

if not configs:
    sys.exit("Aucune configuration JSON trouvee.")

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

summary = []

for index, config in enumerate(configs, 1):

    print(f"\n[{index}/{len(configs)}] {config.name}")

    destination = OUTPUT_DIR / config.stem
    destination.mkdir()

    command = [
        sys.executable,
        str(ROUTEUR / "audit_cli.py"),
        str(config),
        "--os-family", "nokia_sros",
        "--benchmark", BENCHMARK,
        "--output", str(destination / "execution"),
    ]

    row = {
        "configuration": config.name,
        "execution": "ERROR",
        "PASS": 0,
        "FAIL": 0,
        "NEEDS_REVIEW": 0,
        "NOT_APPLICABLE": 0,
        "total": 0,
        "error": "",
    }

    try:
        result = subprocess.run(
            command,
            cwd=ROUTEUR,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )

        if result.returncode != 0:
            raise RuntimeError(
                f"Code de sortie : {result.returncode}"
            )

        # Extraction des rapports depuis le ZIP produit.
        expected = {
            "normalized.json",
            "audit.json",
            "report.html",
        }

        for archive in destination.rglob("*.zip"):
            with zipfile.ZipFile(archive) as z:
                for member in z.namelist():
                    filename = Path(member).name
                    if filename in expected:
                        (destination / filename).write_bytes(
                            z.read(member)
                        )

        # Prise en charge des rapports non archives.
        for filename in expected:
            target = destination / filename
            if not target.exists():
                source = next(
                    destination.rglob(filename), None
                )
                if source:
                    target.write_bytes(source.read_bytes())

        missing = [
            name for name in expected
            if not (destination / name).is_file()
        ]

        if missing:
            raise RuntimeError(
                f"Rapports manquants : {', '.join(missing)}"
            )

        report = json.loads(
            (destination / "audit.json").read_text(
                encoding="utf-8"
            )
        )

        # Recherche de la liste des resultats.
        findings = None

        for container in (report, report.get("audit", {})):
            if not isinstance(container, dict):
                continue

            for key in ("findings", "results", "controls"):
                candidate = container.get(key)

                if isinstance(candidate, list) and candidate:
                    if all(
                        isinstance(item, dict)
                        and "status" in item
                        for item in candidate
                    ):
                        findings = candidate
                        break

            if findings is not None:
                break

        if findings is None:
            raise RuntimeError(
                "Structure des verdicts non reconnue."
            )

        for finding in findings:
            status = finding.get("status")

            if status not in (
                "PASS", "FAIL",
                "NEEDS_REVIEW", "NOT_APPLICABLE"
            ):
                raise RuntimeError(
                    f"Verdict inattendu : {status}"
                )

            row[status] += 1

        row["total"] = len(findings)
        row["execution"] = (
            "SUCCESS" if len(findings) == 42
            else "COUNT_MISMATCH"
        )

        print(
            f"  {row['execution']} | "
            f"PASS={row['PASS']} | "
            f"FAIL={row['FAIL']} | "
            f"REVIEW={row['NEEDS_REVIEW']} | "
            f"N/A={row['NOT_APPLICABLE']}"
        )

    except Exception as exc:
        row["error"] = str(exc)
        print(f"  ERROR : {exc}")

    summary.append(row)

    # Sauvegarde progressive.
    with (OUTPUT_DIR / "summary.csv").open(
        "w", newline="", encoding="utf-8-sig"
    ) as f:
        writer = csv.DictWriter(
            f, fieldnames=list(summary[0]), delimiter=";"
        )
        writer.writeheader()
        writer.writerows(summary)

    (OUTPUT_DIR / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

successful = sum(
    item["execution"] == "SUCCESS"
    for item in summary
)

print("\n" + "=" * 60)
print("CAMPAGNE TERMINEE")
print(f"Configurations : {len(configs)}")
print(f"Executions reussies : {successful}")
print(f"Executions a verifier : {len(configs) - successful}")

for status in (
    "PASS", "FAIL", "NEEDS_REVIEW", "NOT_APPLICABLE"
):
    print(f"{status} : {sum(r[status] for r in summary)}")

print(f"\nResultats : {OUTPUT_DIR}")

sys.exit(0 if successful == len(configs) else 1)
