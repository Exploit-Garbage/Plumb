#!/bin/sh
set -eu

# Admin-side provisioning only. Plumb experts still cannot download tools at runtime.
# Usage:
#   SSHPASS=... scripts/install_preparation_tools.sh root@host [ssh-port] [cfr|ilspy|all|sources]
set -u

if [ "${1:-}" = sources ]; then
  TARGET=
  PORT=22
  MODE=sources
else
  TARGET=${1:-}
  PORT=${2:-22}
  MODE=${3:-all}
fi
BASE=/opt/plumb/preparation-tools
CFR_VERSION=0.152
CFR_SHA256=f686e8f3ded377d7bc87d216a90e9e9512df4156e75b06c655a16648ae8765b2
CFR_URLS='https://repo1.maven.org/maven2/org/benf/cfr/0.152/cfr-0.152.jar https://repo.maven.apache.org/maven2/org/benf/cfr/0.152/cfr-0.152.jar https://maven.aliyun.com/repository/public/org/benf/cfr/0.152/cfr-0.152.jar https://repo.huaweicloud.com/repository/maven/org/benf/cfr/0.152/cfr-0.152.jar'
ILSPY_VERSION=9.1.0.7988
ILSPY_SHA256=2b5058f5ccc164c33b7aabf1a5eb0cf3d3a6af6c145aaf58efd3ed891443af7c
ILSPY_URLS='https://api.nuget.org/v3-flatcontainer/ilspycmd/9.1.0.7988/ilspycmd.9.1.0.7988.nupkg https://globalcdn.nuget.org/packages/ilspycmd.9.1.0.7988.nupkg'

# Source catalog for additional restoration routes. These are not auto-installed until the
# corresponding fixed runner action exists; offline operators may pin and stage them manually.
UNCOMPYLE6_VERSION=3.9.3
UNCOMPYLE6_SHA256=c2b059147afb97498b6cc42eb14bd09dea23f513aee957f461d0ab84a02d3c36
UNCOMPYLE6_URLS='https://files.pythonhosted.org/packages/62/a1/34986d9989501caf794e05f3d893314e209de9fcf7e49f93ae04c1433a74/uncompyle6-3.9.3-py3-none-any.whl https://mirrors.aliyun.com/pypi/web/packages/62/a1/34986d9989501caf794e05f3d893314e209de9fcf7e49f93ae04c1433a74/uncompyle6-3.9.3-py3-none-any.whl https://mirrors.cloud.tencent.com/pypi/packages/62/a1/34986d9989501caf794e05f3d893314e209de9fcf7e49f93ae04c1433a74/uncompyle6-3.9.3-py3-none-any.whl'
WEBCRACK_VERSION=2.16.0
WEBCRACK_SHA256=979f66ce4c10be28f502ab461cd1006027a88ad625f0d4dc68e7f84b38d788ab
WEBCRACK_URLS='https://registry.npmjs.org/webcrack/-/webcrack-2.16.0.tgz https://registry.npmmirror.com/webcrack/-/webcrack-2.16.0.tgz'
ASAR_VERSION=4.3.2
ASAR_SHA256=0408087c32787a8da57177c7f78565d169b8089f0df1e96580f3a33e71d8acb8
ASAR_URLS='https://registry.npmjs.org/@electron/asar/-/asar-4.3.2.tgz https://registry.npmmirror.com/@electron/asar/-/asar-4.3.2.tgz'

show_sources() {
  cat <<SOURCES
preparation_tool source catalog
[installed:cfr] version=$CFR_VERSION sha256=$CFR_SHA256
  $CFR_URLS
[installed:ilspy] version=$ILSPY_VERSION sha256=$ILSPY_SHA256
  $ILSPY_URLS
  runtime=https://dot.net/v1/dotnet-install.sh
[catalog:uncompyle6] version=$UNCOMPYLE6_VERSION sha256=$UNCOMPYLE6_SHA256
  $UNCOMPYLE6_URLS
[catalog:webcrack] version=$WEBCRACK_VERSION sha256=$WEBCRACK_SHA256
  $WEBCRACK_URLS
[catalog:asar] version=$ASAR_VERSION sha256=$ASAR_SHA256
  $ASAR_URLS
SOURCES
}

if [ "$MODE" = sources ]; then
  show_sources
  exit 0
fi

if [ -z "$TARGET" ]; then
  echo "Usage: scripts/install_preparation_tools.sh <user@host|sources> [ssh-port] [cfr|ilspy|all|sources]" >&2
  exit 2
fi

if [ "$MODE" != cfr ] && [ "$MODE" != ilspy ] && [ "$MODE" != all ]; then
  echo "mode must be cfr, ilspy, all, or sources" >&2
  exit 2
fi

shell_quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

run_remote() {
  remote_cmd="sh -s --"
  for arg in "$@"; do
    remote_cmd="$remote_cmd $(shell_quote "$arg")"
  done
  if [ -n "${SSHPASS:-}" ]; then
    sshpass -e ssh -p "$PORT" -o StrictHostKeyChecking=accept-new "$TARGET" "$remote_cmd"
  else
    ssh -p "$PORT" -o StrictHostKeyChecking=accept-new "$TARGET" "$remote_cmd"
  fi
}

run_remote "$MODE" "$BASE" "$CFR_VERSION" "$CFR_SHA256" "$CFR_URLS" \
  "$ILSPY_VERSION" "$ILSPY_SHA256" "$ILSPY_URLS" <<'REMOTE'
set -eu
MODE=$1
BASE=$2
CFR_VERSION=$3
CFR_SHA256=$4
CFR_URLS=$5
ILSPY_VERSION=$6
ILSPY_SHA256=$7
ILSPY_URLS=$8

[ "$(id -u)" = 0 ]
install -d -o root -g root -m 0755 "$BASE"

download_verified() {
  destination=$1
  expected_sha256=$2
  URLS=$3
  for url in $URLS; do
    rm -f "$destination"
    if curl -fsSL --connect-timeout 15 --retry 2 -o "$destination" "$url" \
       && [ "$(sha256sum "$destination" | awk '{print $1}')" = "$expected_sha256" ]; then
      return 0
    fi
  done
  rm -f "$destination"
  return 1
}

if [ "$MODE" = cfr ] || [ "$MODE" = all ]; then
  dir="$BASE/cfr-$CFR_VERSION"
  jar="$dir/cfr-$CFR_VERSION.jar"
  manifest="$dir/manifest.json"
  if [ -f "$jar" ] && [ -f "$manifest" ] && grep -q "\"sha256\":\"$CFR_SHA256\"" "$manifest"; then
    actual_jar=$(sha256sum "$jar" | awk '{print $1}')
    if [ "$actual_jar" = "$CFR_SHA256" ]; then
      printf 'cfr %s already ready: %s\n' "$CFR_VERSION" "$jar"
      jar=
    fi
  fi
  if [ -n "${jar:-}" ]; then
    tmpc=$(mktemp "$BASE/cfr.XXXXXX")
    download_verified "$tmpc" "$CFR_SHA256" "$CFR_URLS"
    install -d -o root -g root -m 0755 "$dir"
    install -o root -g root -m 0444 "$tmpc" "$jar"
    printf '{"version":"%s","path":"%s","sha256":"%s"}\n' \
      "$CFR_VERSION" "$jar" "$CFR_SHA256" > "$manifest.tmp"
    chmod 0444 "$manifest.tmp"
    mv -f "$manifest.tmp" "$manifest"
    rm -f "$tmpc"
    printf 'cfr %s ready: %s\n' "$CFR_VERSION" "$jar"
  fi
fi

if [ "$MODE" = ilspy ] || [ "$MODE" = all ]; then
  dir="$BASE/ilspycmd-$ILSPY_VERSION"
  if ! command -v "$BASE/dotnet/dotnet" >/dev/null 2>&1; then
    install -d -o root -g root -m 0755 "$BASE/dotnet"
    tmpd=$(mktemp "$BASE/dotnet-install.XXXXXX")
    curl -fsSL --retry 3 -o "$tmpd" https://dot.net/v1/dotnet-install.sh
    bash "$tmpd" --runtime dotnet --channel 8.0 --install-dir "$BASE/dotnet" >/dev/null
    rm -f "$tmpd"
    find "$BASE/dotnet" -type f -exec chmod a-w {} +
    find "$BASE/dotnet" -type d -exec chmod 0555 {} +
  fi

  manifest="$dir/manifest.json"
  wrapper="$BASE/ilspycmd-$ILSPY_VERSION-current/ilspycmd"
  if [ -f "$wrapper" ] && [ -x "$wrapper" ] && [ -f "$manifest" ] \
      && grep -q "\"sha256\":\"$ILSPY_SHA256\"" "$manifest" \
      && [ -f "$dir/package/tools/net8.0/any/ilspycmd.dll" ]; then
    printf 'ilspy %s already ready: %s\n' "$ILSPY_VERSION" "$wrapper"
  else
    tmpn=$(mktemp "$BASE/ilspy.XXXXXX.nupkg")
    download_verified "$tmpn" "$ILSPY_SHA256" "$ILSPY_URLS"
    old=
    if [ -d "$dir" ]; then
      old="$dir.old-$(date +%s)"
      mv "$dir" "$old"
    fi
    install -d -o root -g root -m 0755 "$dir"
    unzip -q "$tmpn" -d "$dir/package"
    install -d -o root -g root -m 0755 "$(dirname "$wrapper")"
    cat > "$wrapper.tmp" <<WRAP
#!/bin/sh
exec "$BASE/dotnet/dotnet" "$dir/package/tools/net8.0/any/ilspycmd.dll" "\$@"
WRAP
    install -o root -g root -m 0555 "$wrapper.tmp" "$wrapper"
    printf '{"version":"%s","path":"%s","sha256":"%s"}\n' \
      "$ILSPY_VERSION" "$wrapper" "$ILSPY_SHA256" > "$manifest.tmp"
    chmod 0444 "$manifest.tmp"
    mv -f "$manifest.tmp" "$manifest"
    rm -f "$tmpn" "$wrapper.tmp" "$BASE/.ilspy-sha256.tmp"
    if [ -n "${old:-}" ]; then
      rm -rf "$old"
    fi
    printf 'ilspy %s ready: %s\n' "$ILSPY_VERSION" "$wrapper"
  fi
fi
REMOTE
