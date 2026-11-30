
import json
import os
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "raw" / "canary" / "transport"

OUTPUT.mkdir(parents=True, exist_ok=True)

agy = shutil.which("agy")

if not agy:
    raise RuntimeError("Antigravity CLI not found")

marker = str(uuid.uuid4())

prompt = (
    "Teste sintetico de transporte de dados.\n"
    "Nao utilize ferramentas externas.\n"
    "Ignore o preenchimento abaixo.\n"
    + ("Texto sintetico sem significado experimental.\n" * 2500)
    + "\nRetorne exclusivamente um objeto JSON com o campo "
    + "'marker' contendo o seguinte identificador:\n"
    + marker
)

env = os.environ.copy()

for key in (
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GENAI_USE_GCA",
):
    env.pop(key, None)

schema = {
    "type": "object",
    "properties": {
        "marker": {"type": "string"}
    },
    "required": ["marker"],
    "additionalProperties": False
}

command = [
    agy,
    "--input-format", "stream-json",
    "--output-format", "stream-json",
    "--model", "gemini-4-hydrogen-medium",
    "--effort", "medium",
    "--sandbox",
    "--disable-slash-commands",
    "--settings", str(ROOT / "config" / "agy-settings.json"),
    "--json-schema", json.dumps(schema),
    "--print-timeout", "180s",
    "--print="
]

payload = {
    "event": "user",
    "message": {
        "content": prompt
    }
}

stdin_data = (
    json.dumps(payload, ensure_ascii=False) + "\n"
).encode("utf-8")

run_dir = OUTPUT / str(uuid.uuid4())
run_dir.mkdir()

(run_dir / "prompt.txt").write_text(
    prompt, encoding="utf-8"
)

(run_dir / "expected_marker.txt").write_text(
    marker, encoding="utf-8"
)

print("Prompt bytes:", len(prompt.encode("utf-8")))
print("Expected marker:", marker)

with tempfile.TemporaryDirectory() as cwd:
    with (
        (run_dir / "execution.jsonl").open("wb") as stdout,
        (run_dir / "stderr.log").open("wb") as stderr
    ):
        try:
            result = subprocess.run(
                command,
                input=stdin_data,
                stdout=stdout,
                stderr=stderr,
                cwd=cwd,
                env=env,
                timeout=210
            )

            print("Exit code:", result.returncode)

        except subprocess.TimeoutExpired:
            print("Execution timed out")

print("Artifacts:", run_dir)
