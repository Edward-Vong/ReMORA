"""Create baseline evaluation run manifests."""

from __future__ import annotations

import argparse

try:
    from .common.manifest import add_manifest_args, create_manifest_from_args
except ImportError:
    from common.manifest import add_manifest_args, create_manifest_from_args


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create a ReMORA baseline reconnaissance run manifest."
    )
    add_manifest_args(parser)
    parser.set_defaults(condition="baseline")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.condition = "baseline"
    manifest_path = create_manifest_from_args(args)
    print(manifest_path)


if __name__ == "__main__":
    main()
