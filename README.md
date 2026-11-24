# ReleaseGuard

A security gate for OCI container images.

## Goal

Verify the origin, integrity and security policy compliance
of container images before approving their promotion.

## MVP

- Verify signed GitHub build provenance
- Require an authorized repository and workflow
- Scan images for known vulnerabilities
- Generate an SBOM
- Evaluate a versioned security policy
- Reject unauthorized or non-compliant artifacts
- Produce a machine-readable verification report
- Demonstrate approval and rejection scenarios

## Status

Under development — Kayky Academy Project 02.
