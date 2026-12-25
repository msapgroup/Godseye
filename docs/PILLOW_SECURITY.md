# Pillow ImageMath advisory

GitHub Dependabot alert #11 tracks [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9), an ImageMath integer divide/modulo crash. GitHub's advisory lists Pillow 13.0.0 and earlier as affected and does not list a patched release. Keep the Dependabot alert open until an upstream fix is published and the dependency is upgraded and validated.

GODSEYE's server code does not use Pillow ImageMath. Its remote-support frame endpoint accepts JPEG only and passes an explicit JPEG-only format list to Pillow, preventing it from selecting the TIFF decoder for that endpoint. The checks in `tests/test_imagemath_guard.py` and `tests/test_v430_remote_access_hardening.py` help prevent regressions. This is defense in depth, not an upstream Pillow fix and not a guarantee about third-party code.

When Pillow publishes a patched version, update the pinned dependency, test supported server platforms (including Raspberry Pi), and let GitHub re-evaluate the alert. Do not dismiss the dependency alert solely because these application-side protections are present.
