"""Read the SQL files used during Okta preprocessing."""

from pathlib import Path
from typing import Final

SQL_TRANSFORMS_PATH: Final[Path] = Path(__file__).parent / "sql"
SCHEMA_PLACEHOLDER: Final[str] = "__SCHEMA__"


def read_sql(filename: str, schema: str) -> str:
    """Read one SQL file and substitute the schema used by preprocessing.

    Args:
        filename: Name of the SQL file in the collector's SQL directory.
        schema: DuckDB schema holding the collected Okta tables.

    Raises:
        OSError: The SQL file cannot be read.
    """
    return (
        (SQL_TRANSFORMS_PATH / filename)
        .read_text(encoding="utf-8")
        .replace(SCHEMA_PLACEHOLDER, schema)
    )
