# Quickstart and installation

Use a trusted source checkout on Linux, Python 3.11 or later, procfs and maintained system OpenSSL. Git is required to obtain source and run source-bound release checks. The adapter-format subset alone is tested on macOS and Windows; full runtime support is not established. No provider accounts or Python runtime dependencies are required.

Clone the repository and enter its root before using the following examples. Run one command at a time; exit 3 is intentional for incomplete evidence.

```sh
python3 -m aap --version
python3 check.py examples/pass.json
python3 check.py examples/finding.json
python3 -m aap report inspect --input spec/aap03/examples/evidence-incomplete.json
python3 -m examples.aap25_demo
```

The legacy checker returns 0 for no findings in its limited fixture, 1 for the finding fixture. The SDK inspection returns 3 (advisory), never a clean security verdict. The demo uses only checked-in synthetic inputs, does not dispatch tools and exits 0 when its demonstration checks complete.

## Isolated installation

Create a private virtual environment using `python3 -m venv .venv`. From a trusted checkout, build and independently test wheel and sdist using `python3 scripts/package_acceptance.py --retain`. See the [packaging contract](../engineering/public-sdk.md) and [supply-chain verification](../engineering/supply-chain.md). Verify the candidate archive, its source-bound integrity and required attestations before installation. Use the environment's pip with --no-index --no-deps and the exact verified wheel path. Do not install from an unreviewed index or use sudo. No stable PyPI release or editable installation is promised. Source fixtures, demo and simulation are checkout-only.

Use `aap --help` after installation. The [interface reference](interfaces.md) distinguishes assessment exit codes from the legacy checker. Use a fresh environment for each version.

For deployment, platform-specific limits, package acceptance and safe rollback, see [AAP-26 deployment and portability](../engineering/deployment-portability.md).
