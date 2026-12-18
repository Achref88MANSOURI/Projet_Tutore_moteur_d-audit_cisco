"""Run the selected Nokia profile against a directory of native JSON files."""
import argparse
import csv
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from zipfile import BadZipFile, ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from routeur.nokia.catalogue import BENCHMARK_ID, manifest

ROOT = Path(__file__).resolve().parents[2]
ROUTEUR = ROOT / "routeur"
REPORTS = ("normalized.json", "audit.json", "report.html", "report.json")
VERDICTS = ("PASS", "FAIL", "NEEDS_REVIEW", "NOT_APPLICABLE")


def expected_ids(benchmark):
    profile = manifest()
    if profile["metadata"]["benchmark_id"] != benchmark:
        raise ValueError("Profil Nokia inconnu.")
    identifiers = [row["id"] for row in profile["rules"]]
    if (not identifiers or len(identifiers) != len(set(identifiers))
            or len(identifiers) != profile["metadata"]["predicate_count"]):
        raise ValueError("Manifest Nokia incohérent.")
    return set(identifiers)


def read_reports(destination):
    for archive in destination.rglob("*.zip"):
        with ZipFile(archive) as bundle:
            for member in bundle.infolist():
                filename = Path(member.filename).name
                if filename in REPORTS:
                    target = destination / filename
                    with target.open("xb") as output:
                        output.write(bundle.read(member))
    for filename in REPORTS:
        target = destination / filename
        if not target.exists():
            source = next(destination.rglob(filename), None)
            if source:
                target.write_bytes(source.read_bytes())
        if not target.is_file() or not target.stat().st_size:
            raise ValueError(f"Rapport manquant ou vide : {filename}")
    return json.loads((destination / "audit.json").read_text(encoding="utf-8"))


def count_results(report, benchmark, expected):
    if not isinstance(report, dict) or report.get("benchmark_id") != benchmark:
        raise ValueError("Profil du rapport différent du profil sélectionné.")
    findings = report.get("results")
    if not isinstance(findings, list):
        raise ValueError("Structure des verdicts non reconnue.")
    counts = dict.fromkeys(VERDICTS, 0)
    observed = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Structure du verdict non reconnue.")
        identifier, status = finding.get("id"), finding.get("status")
        if not isinstance(identifier, str) or identifier not in expected:
            raise ValueError("Identifiant de contrôle absent du manifest.")
        if identifier in observed:
            raise ValueError("Identifiant de contrôle dupliqué.")
        if not isinstance(status, str) or status not in counts:
            raise ValueError("Verdict inattendu.")
        counts[status] += 1
        observed.add(identifier)
    if observed != expected:
        raise ValueError("Contrôles manquants par rapport au manifest.")
    return counts


def run_configuration(config, destination, benchmark, expected):
    destination.mkdir()
    command = [
        sys.executable, str(ROUTEUR / "audit_cli.py"), str(config),
        "--os-family", "nokia_sros", "--benchmark", benchmark,
        "--output", str(destination / "execution"),
    ]
    row = dict(configuration=config.name, execution="ERROR", **dict.fromkeys(VERDICTS, 0),
               total=0, error="")
    try:
        process = subprocess.run(command, cwd=ROUTEUR, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, timeout=180)
        if process.returncode:
            raise RuntimeError(f"Code de sortie : {process.returncode}")
        counts = count_results(read_reports(destination), benchmark, expected)
        row.update(counts, total=sum(counts.values()), execution="SUCCESS")
    except (OSError, ValueError, RuntimeError, BadZipFile, subprocess.TimeoutExpired) as error:
        row["error"] = str(error)
    return row


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, default=ROOT / "resources/nokia/corpora/02_adapted")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--benchmark", choices=(BENCHMARK_ID,), default=BENCHMARK_ID)
    args = parser.parse_args(argv)
    configs = sorted(args.input_dir.resolve().glob("*.json"))
    if not configs:
        parser.error(f"Aucune configuration JSON dans {args.input_dir}")
    expected = expected_ids(args.benchmark)
    output = (args.output_dir or ROOT / "resources/private/runs/nokia_batch_results" /
              datetime.now().strftime("%Y%m%d_%H%M%S_%f")).resolve()
    output.mkdir(parents=True)
    summary = []
    for index, config in enumerate(configs, 1):
        row = run_configuration(config, output / config.stem, args.benchmark, expected)
        summary.append(row)
        print(f"[{index}/{len(configs)}] {config.name} : {row['execution']} ({row['total']}/{len(expected)})")
        with (output / "summary.csv").open("w", newline="", encoding="utf-8-sig") as destination:
            writer = csv.DictWriter(destination, fieldnames=list(row), delimiter=";")
            writer.writeheader()
            writer.writerows(summary)
        (output / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Résultats : {output}")
    return int(any(row["execution"] != "SUCCESS" for row in summary))


if __name__ == "__main__":
    raise SystemExit(main())
