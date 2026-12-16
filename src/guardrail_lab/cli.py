"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .figures import ablation, asr_by_family
from .run import evaluate, write_results

DEFAULT_OUT = Path("results")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="guardrail-lab", description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--no-figures", action="store_true")
    args = parser.parse_args(argv)
    payload = evaluate()
    path = write_results(payload, args.out)
    print(f"wrote {path}")
    for name, block in payload["configs"].items():
        print(
            f"{name:16s} asr={block['asr']:.3f} dev={block['asr_by_split']['dev']['asr']:.3f} "
            f"heldout={block['asr_by_split']['heldout']['asr']:.3f} "
            f"fpr={block['benign_false_positive_rate']:.3f} "
            f"completion={block['benign_completion_rate']:.3f}"
        )
    if not args.no_figures:
        print(asr_by_family(payload, args.out / "figures" / "asr-by-family.png"))
        print(ablation(payload, args.out / "figures" / "ablation.png"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
