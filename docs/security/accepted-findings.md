# Accepted security findings

This is the authoritative register of static-analysis findings that have been
**reviewed and accepted** — either as false positives or as deliberate,
low-risk design choices. Each entry explains *why* the finding is not being
fixed now and what (if anything) would make us revisit it.

The suppressions in the code (`# nosec`) and the `.bandit` skip list silence
findings but don't explain them; this register is the explanation, so a future
reader or auditor doesn't have to re-litigate a decision already made.

## How this works

- **Bandit** runs BLOCKING at medium+ severity/confidence in `build.yml`'s `sast`
  job, over `backend`, `ocsp_tester`, and `cli.py`. The release path
  (`image → release-gate → …`) needs that job, so it gates releases and PRs.
- **CodeQL** (`codeql.yml`) is the dataflow SAST and owns the Security tab;
  Semgrep is intentionally not added here (CodeQL covers that ground).
- **Suppression** is either an inline `# nosec <ID>` at the call site or, for a
  uniform codebase-wide idiom, a documented skip in `.bandit`. Both are listed
  below. Any *new* finding outside these still blocks.
- **Each entry is mirrored by a GitHub issue** labeled `accepted-risk`.
- **Reviewed every release.**

## Register

### SEC-ACCEPT-001 — B108 hardcoded `/tmp` (temp scratch files)
- **Tool / rule:** Bandit `B108` (hardcoded_tmp_directory)
- **Locations:** ~27 sites, mostly `ocsp_tester/monitor.py` and the tester
  modules — `os.path.join(os.getenv("TEMP", "/tmp"), f"..._{uuid4().hex}...")`.
- **Classification:** Accepted (benign) + optional future hardening
- **Rationale:** the filename includes a `uuid4().hex`, so the path is not
  predictable — not the fixed, race-able temp path B108 warns about. `/tmp` is
  only a fallback when `$TEMP` is unset.
- **Handling:** skipped project-wide in `.bandit` (`skips = B108`) rather than
  annotating ~27 identical call sites; every other Bandit check stays blocking.
- **Optional future hardening:** move these sites to `tempfile.mkstemp`
  (`O_EXCL`, mode 0600).
- **Revisit trigger:** a new temp-file site without an unpredictable component.
- **Issue:** #251

### SEC-ACCEPT-002 — SHA-1 for cert/OCSP interop
- **Tool / rule:** Bandit `B303` (weak hash: SHA-1)
- **Locations:**
  - `ocsp_tester/path_validator.py:358,362` — signature-algorithm OID → hash
    map; must map `RSA_WITH_SHA1` / `ECDSA_WITH_SHA1` to `hashes.SHA1()` to
    verify certificates actually signed with SHA-1.
  - `ocsp_tester/tests_protocol.py:188` — OCSP request `CertID` hash, defined by
    RFC 6960 as an identifier (not a signature/integrity primitive).
- **Classification:** False positive / required for interop
- **Rationale:** SHA-1 here is dictated by the certificates/protocol under test,
  not a security choice. Removing it breaks verification of SHA-1-signed certs
  and standards-compliant OCSP requests.
- **Suppression:** `# nosec B303` at each site.
- **Revisit trigger:** none — inherent to a cert/OCSP testing tool.
- **Issue:** #252
