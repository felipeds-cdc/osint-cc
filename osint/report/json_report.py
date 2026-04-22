"""
osint/report/json_report.py — Exporta relatório em JSON estruturado
"""

from __future__ import annotations

import json
from pathlib import Path

from osint.models import OSINTReport


class JSONReporter:
    def __init__(self, report: OSINTReport, output_dir: Path) -> None:
        self.report     = report
        self.output_dir = output_dir

    def save(self) -> Path:
        ts       = self.report.started_at.strftime("%Y%m%d_%H%M%S")
        target   = self.report.target.value.replace("/", "_")
        filename = f"osint_{target}_{ts}.json"
        path     = self.output_dir / filename

        data = json.loads(
            self.report.model_dump_json(indent=2, exclude_none=True)
        )

        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        return path
