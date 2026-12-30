# SPDX licence texts

The licence texts `collect-notices.sh` adds for a NuGet package that carries
no licence file but declares a `<license type="expression">`. One file per
SPDX identifier, `<id>.txt`. An expression with no file here fails the build.

| File | Source |
|---|---|
| `MIT.txt` | https://github.com/spdx/license-list-data/blob/67703f3a37fea2bb626dd88c4ac8adb7f8113209/text/MIT.txt |
