# Chapter 25: Software supply chain

- `sbom_check.py`: check a CycloneDX SBOM against the 2026 SBOM
  Minimum Elements, add missing document-level elements, diff two SBOMs.
- `fixtures/`: real Syft 1.57.2 output (CycloneDX 1.7). `sbom-v1.json`
  and `sbom-v2.json` come from requirements files in `sample/`;
  `sbom-installed.json` comes from installed packages, with file
  entries turned off (`SYFT_FILE_METADATA_SELECTION=none`).
- `workflows/release.yml`: build, push to GHCR, SBOM, provenance and
  SBOM attestations, verification. It expects the `app/` folder from
  Chapter 24 at the repository root.
