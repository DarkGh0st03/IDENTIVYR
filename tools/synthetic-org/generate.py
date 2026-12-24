#!/usr/bin/env python3
"""IDENTIVYR synthetic organization generator v0 (fictional data for the lab).

  generate.py generate --seed N --output DIR [--profile small|medium|large] [--humans N] [--nhi N]
                       [--accounts N] [--resources N] [--relationships N] [--groups N]
                       [--reference-date YYYY-MM-DD] [--force]
  generate.py validate DIR
  generate.py export-hr DIR --output HR_DIR [--force]
  generate.py export-kubernetes DIR --output FIXTURES_DIR --evaluation EVALUATION_DIR [--namespaces N] [--force]
  generate.py export-postgresql DIR --output FIXTURES_DIR --evaluation EVALUATION_DIR [--force]
  generate.py export-active-directory DIR --output FIXTURES_DIR --evaluation EVALUATION_DIR [--force]
  generate.py export-governance DIR --output SCENARIO_DIR --evaluation EVALUATION_DIR [--force]
  generate.py export-governance-lab DIR --output SCENARIO_DIR --evaluation EVALUATION_DIR --directory-source KEY --cluster-source KEY [--force]

The seed is mandatory: the same seed and configuration always give byte-identical files.
Exit status: 0 success, 1 validation failure, 2 invalid configuration or usage.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import synthetic_org as so  # noqa: E402
import kubernetes_fixtures as kf  # noqa: E402
import ad_fixtures as af  # noqa: E402
import postgresql_fixtures as pf  # noqa: E402
import governance_fixtures as gf  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    gen = commands.add_parser("generate", help="generate a dataset")
    gen.add_argument("--seed", type=int, required=True)
    gen.add_argument("--output", type=Path, required=True)
    gen.add_argument("--profile", default="small", choices=sorted(so.PROFILES))
    for size in so.PROFILES["small"]:
        gen.add_argument(f"--{size}", type=int, help=f"override the profile's {size}")
    gen.add_argument("--reference-date", default=so.DEFAULT_REFERENCE_DATE)
    gen.add_argument("--force", action="store_true", help="replace an existing generated dataset in OUTPUT")
    val = commands.add_parser("validate", help="check manifest hashes and referential integrity")
    val.add_argument("directory", type=Path)
    hr = commands.add_parser("export-hr", help="export the HR source system (CSV, read-only files) of a dataset")
    hr.add_argument("directory", type=Path)
    hr.add_argument("--output", type=Path, required=True)
    hr.add_argument("--force", action="store_true", help="replace an existing HR export in OUTPUT")
    k8s = commands.add_parser("export-kubernetes",
                              help="export Kubernetes RBAC fixtures and, separately, their evaluation manifest")
    k8s.add_argument("directory", type=Path)
    k8s.add_argument("--output", type=Path, required=True, help="directory for fixtures.json (applied to the lab cluster)")
    k8s.add_argument("--evaluation", type=Path, required=True,
                     help="directory for evaluation.json (ground truth for comparison; never given to discovery)")
    k8s.add_argument("--namespaces", type=int, default=kf.DEFAULT_NAMESPACES)
    k8s.add_argument("--force", action="store_true", help="replace existing files")
    pg = commands.add_parser("export-postgresql",
                             help="export PostgreSQL catalog fixtures and, separately, their evaluation manifest")
    pg.add_argument("directory", type=Path)
    pg.add_argument("--output", type=Path, required=True, help="directory for fixtures.sql (run on the lab target)")
    pg.add_argument("--evaluation", type=Path, required=True,
                    help="directory for evaluation.json (ground truth for comparison; never given to discovery)")
    pg.add_argument("--force", action="store_true", help="replace existing files")
    ad = commands.add_parser("export-active-directory",
                             help="export Active Directory fixtures (LDIF) and, separately, their evaluation manifest")
    ad.add_argument("directory", type=Path)
    ad.add_argument("--output", type=Path, required=True, help="directory for fixtures.ldif (added on the lab DC)")
    ad.add_argument("--evaluation", type=Path, required=True,
                    help="directory for evaluation.json (ground truth for comparison; never given to discovery)")
    ad.add_argument("--force", action="store_true", help="replace existing files")
    gov = commands.add_parser("export-governance",
                              help="export the governance scenario (observations, declarations) and, separately, its evaluation manifest")
    gov.add_argument("directory", type=Path)
    gov.add_argument("--output", type=Path, required=True, help="directory for observations.json and declarations.json")
    gov.add_argument("--evaluation", type=Path, required=True,
                     help="directory for evaluation.json (ground truth for comparison; never given to the rules)")
    gov.add_argument("--force", action="store_true", help="replace existing files")
    lab = commands.add_parser("export-governance-lab",
                              help="export the same scenario for the lab targets (declarations, changes to the cluster) and its manifest")
    lab.add_argument("directory", type=Path)
    lab.add_argument("--output", type=Path, required=True, help="directory for declarations.json, drift.json and correction.json")
    lab.add_argument("--evaluation", type=Path, required=True,
                     help="directory for evaluation.json (ground truth for comparison; never given to the rules)")
    lab.add_argument("--directory-source", required=True, help="the source key of the lab's directory")
    lab.add_argument("--cluster-source", required=True, help="the source key of the lab's cluster")
    lab.add_argument("--force", action="store_true", help="replace existing files")
    args = parser.parse_args(argv)

    if args.command == "generate":
        try:
            config = so.Config.of(args.profile, args.seed, args.reference_date,
                                  **{size: getattr(args, size) for size in so.PROFILES["small"]})
            manifest = so.write(config, args.output, force=args.force)
        except so.ConfigurationError as e:
            print(f"generate: invalid configuration: {e}", file=sys.stderr)
            return 2
        counts = ", ".join(f"{k}={v}" for k, v in manifest["counts"].items())
        print(f"generate: dataset {manifest['dataset_id']} (profile {config.profile}, seed {config.seed}) in {args.output}")
        print(f"generate: {counts}")
        return 0

    if args.command == "export-hr":
        try:
            digests = so.export_hr(args.directory, args.output, force=args.force)
        except so.ConfigurationError as e:
            print(f"export-hr: {e}", file=sys.stderr)
            return 2
        for name, digest in digests.items():
            print(f"export-hr: {args.output / name} sha256 {digest}")
        return 0

    if args.command == "export-kubernetes":
        try:
            digests = kf.export_kubernetes(args.directory, args.output, args.evaluation, args.namespaces, force=args.force)
        except so.ConfigurationError as e:
            print(f"export-kubernetes: {e}", file=sys.stderr)
            return 2
        for name, digest in digests.items():
            print(f"export-kubernetes: {name} sha256 {digest}")
        return 0

    if args.command == "export-postgresql":
        try:
            digests = pf.export_postgresql(args.directory, args.output, args.evaluation, force=args.force)
        except so.ConfigurationError as e:
            print(f"export-postgresql: {e}", file=sys.stderr)
            return 2
        for name, digest in digests.items():
            print(f"export-postgresql: {name} sha256 {digest}")
        return 0

    if args.command == "export-active-directory":
        try:
            digests = af.export_active_directory(args.directory, args.output, args.evaluation, force=args.force)
        except so.ConfigurationError as e:
            print(f"export-active-directory: {e}", file=sys.stderr)
            return 2
        for name, digest in digests.items():
            print(f"export-active-directory: {name} sha256 {digest}")
        return 0

    if args.command in ("export-governance", "export-governance-lab"):
        try:
            if args.command == "export-governance":
                digests = gf.export_governance(args.directory, args.output, args.evaluation, force=args.force)
            else:
                digests = gf.export_governance_lab(args.directory, args.output, args.evaluation, args.directory_source,
                                                   args.cluster_source, force=args.force)
        except so.ConfigurationError as e:
            print(f"{args.command}: {e}", file=sys.stderr)
            return 2
        for name, digest in digests.items():
            print(f"{args.command}: {name} sha256 {digest}")
        return 0

    problems = so.validate_directory(args.directory)
    if problems:
        for problem in problems[:50]:
            print(f"validate: {problem}", file=sys.stderr)
        print(f"validate: FAILED ({len(problems)} problem(s))", file=sys.stderr)
        return 1
    print(f"validate: {args.directory} is valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
