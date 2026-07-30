import argparse
import hashlib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "database" / "content_guard.onnx"
MANIFEST_PATH = ROOT / "docker" / "content_guard.onnx.sha256"
PARTS_DIR = ROOT / ".release-artifacts" / "model-v1"
PART_PREFIX = "content_guard.onnx.part-"
CHUNK_SIZE = 64 * 1024 * 1024


def expected_digest() -> str:
    return MANIFEST_PATH.read_text(encoding="utf-8").split()[0].lower()


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def split_model() -> None:
    actual = file_digest(MODEL_PATH)
    expected = expected_digest()
    if actual != expected:
        raise SystemExit(f"model checksum mismatch: {actual}")

    PARTS_DIR.mkdir(parents=True, exist_ok=True)
    for old_part in PARTS_DIR.glob(f"{PART_PREFIX}*"):
        old_part.unlink()

    with MODEL_PATH.open("rb") as source:
        index = 0
        while chunk := source.read(CHUNK_SIZE):
            part = PARTS_DIR / f"{PART_PREFIX}{index:03d}"
            part.write_bytes(chunk)
            print(f"wrote {part.relative_to(ROOT)} ({len(chunk)} bytes)")
            index += 1


def join_model() -> None:
    parts = sorted(PARTS_DIR.glob(f"{PART_PREFIX}*"))
    if not parts:
        raise SystemExit(f"no model parts found in {PARTS_DIR}")

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = MODEL_PATH.with_suffix(".onnx.tmp")
    with temporary.open("wb") as target:
        for part in parts:
            with part.open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    target.write(chunk)

    actual = file_digest(temporary)
    expected = expected_digest()
    if actual != expected:
        temporary.unlink(missing_ok=True)
        raise SystemExit(f"reconstructed model checksum mismatch: {actual}")
    temporary.replace(MODEL_PATH)
    print(f"verified {MODEL_PATH.relative_to(ROOT)} ({actual})")


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare or restore ONNX release parts.")
    parser.add_argument("command", choices=("split", "join"))
    args = parser.parse_args()
    if args.command == "split":
        split_model()
    else:
        join_model()


if __name__ == "__main__":
    main()
