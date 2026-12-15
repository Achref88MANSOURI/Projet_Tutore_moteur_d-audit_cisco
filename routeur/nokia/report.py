"""Standalone HTML export for the native Nokia audit report."""
import json
from html import escape


def report_html(audit, catalog):
    def formatted(value):
        return escape(json.dumps(value, ensure_ascii=False, indent=2))

    planes = {'management': 'Management', 'control': 'Control', 'data': 'Data Plane'}
    sections = []
    for plane, title in planes.items():
        rows = []
        for row in audit['results']:
            if row['plane'] != plane:
                continue
            source = f'STIG {row["stig_status"]}' if row['stig_id'] else row['control_source']
            summary = ' · '.join(value for value in (row['id'], row['stig_id'], row['severity'],
                                                     row['status'], row['title']) if value)
            rows.append(f'<details><summary>{escape(summary)}</summary>'
                        f'<p>{escape(row["criterion"])} · {escape(source)}</p>'
                        f'<h3>Preuves et motifs</h3><pre>{formatted(row["checks"])}</pre>'
                        f'<h3>Remédiation de référence</h3><pre>{escape(row["remediation_reference"])}</pre></details>')
        sections.append(f'<h2>{title}</h2>' + ''.join(rows))
    missing = ''.join(f'<li>{escape(row["stig_id"])} · {escape(row["severity"])} · {escape(row["title"])}</li>'
                      for row in catalog['controls'] if 'id' not in row)
    heading = escape(catalog['metadata']['name'])
    return ('<!doctype html><html lang="fr"><meta charset="utf-8">'
            f'<title>{heading}</title><style>body{{font:16px system-ui;margin:2rem;max-width:85rem}}'
            'pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer}details{padding:.4rem}</style>'
            f'<h1>{heading}</h1><p>{escape(audit["disclaimer"])}</p>'
            f'<h2>Contrat d’entrée et provenance</h2><pre>{formatted(audit["source"])}</pre>'
            f'<pre>{formatted(audit.get("resolution_summary", {}))}</pre>'
            f'<pre>{formatted(audit["summary_by_plane"])}</pre>'
            f'<pre>{formatted(audit.get("summary_by_source", {}))}</pre>' + ''.join(sections) +
            f'<h2>Exigences sans prédicat</h2><ol>{missing}</ol>'
            f'<h2>Diagnostics de résolution</h2><pre>{formatted(audit["resolution_diagnostics"])}</pre>'
            f'<h2>Références de configuration</h2><pre>{formatted(audit["configuration_references"])}</pre>'
            '<h2>Limites</h2>'
            f'<pre>{formatted(audit["limitations"])}</pre></html>')
