import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "threatlens.db"


def initialize_database():
	with sqlite3.connect(DB_PATH) as conn:
		conn.execute("""
			CREATE TABLE IF NOT EXISTS investigations (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				module TEXT NOT NULL,
				created_at TEXT NOT NULL,
				score INTEGER NOT NULL,
				risk TEXT NOT NULL,
				findings TEXT NOT NULL
			)
		""")

		columns = {
			row[1]
			for row in conn.execute(
				"PRAGMA table_info(investigations)"
			)
		}

		if "intelligence" not in columns:
			conn.execute("""
				ALTER TABLE investigations
				ADD COLUMN intelligence TEXT
				DEFAULT '{}'
			""")

		if "indicator" not in columns:
			conn.execute("""
				ALTER TABLE investigations
				ADD COLUMN indicator TEXT
				DEFAULT ''
			""")


def save_investigation(module, result):
	with sqlite3.connect(DB_PATH) as conn:
		cursor = conn.execute("""
			INSERT INTO investigations
			(
				module,
				created_at,
				score,
				risk,
				findings,
				intelligence,
				indicator
			)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		""", (
			module,
			datetime.now(timezone.utc).isoformat(),
			result["score"],
			result["risk"],
			json.dumps(result["findings"]),
			json.dumps(result.get("intelligence", {})),
			result.get("indicator", "")
		))

		return f"CYBROT-TL-{cursor.lastrowid:04d}"


def get_investigations():
	with sqlite3.connect(DB_PATH) as conn:
		conn.row_factory = sqlite3.Row

		rows = conn.execute("""
			SELECT * FROM investigations
			ORDER BY id DESC
		""").fetchall()

		return [dict(row) for row in rows]


def get_statistics():
	records = get_investigations()

	return {
		"total": len(records),

		"high_risk": sum(
			row["risk"] in ("High", "Critical")
			for row in records
		),

		"critical": sum(
			row["risk"] == "Critical"
			for row in records
		),

		"intelligence_cases": sum(
			row["module"] == "Threat Intelligence"
			for row in records
		),

		"enriched_cases": sum(
			bool(json.loads(
				row.get("intelligence") or "{}"
			))
			for row in records
		)
	}
