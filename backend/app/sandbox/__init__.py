"""The test sandbox runner (PHASE4_CLI_DESIGN.md 9.5, fixes P7).

  service.py  the runner: a small HTTP service on a host of its own (a gVisor node pool in production). It receives a
              project's files, runs its tests in throwaway containers with no network (runtime CATAPHRACT_SANDBOX_RUNTIME,
              e.g. runsc), and returns the results. It holds no database, secrets or object storage.
  client.py   what workers call (remediation/testing.run_tests when CATAPHRACT_SANDBOX_URL is set). Workers never need
              a Docker socket.
"""
