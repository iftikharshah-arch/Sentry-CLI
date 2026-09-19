"""Export the FastAPI contract for frontend type generation."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import create_app


def main() -> None:
    output = Path(__file__).resolve().parents[2] / "frontend-handoff" / "frontend" / "openapi.json"
    output.write_text(json.dumps(create_app().openapi(), indent=2), encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
