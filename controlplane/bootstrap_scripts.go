package controlplane

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	publicBaseURLAllowRe = regexp.MustCompile(`^[A-Za-z0-9._:/\-\[\]]+$`)
	bootstrapTokenAllowRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// BootstrapCommands holds ready-to-copy enrollment commands for each supported platform.
type BootstrapCommands struct {
	Linux   string `json:"linux"`
	MacOS   string `json:"macos"`
	Windows string `json:"windows"`
	Docker  string `json:"docker"`
	Android string `json:"android"`
}

// ValidatePublicBaseURL strictly validates an external control-plane base URL
// using a strict ASCII allowlist (http:// or https://, host[:port][/path], zero shell metacharacters).
func ValidatePublicBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("public base URL must not be empty")
	}
	if !publicBaseURLAllowRe.MatchString(s) {
		return "", errors.New("public base URL contains disallowed characters")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("invalid public base URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("public base URL must use http or https scheme (got %q)", u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("public base URL must be a plain base URL without userinfo, query, or fragment")
	}
	clean := strings.TrimRight(u.String(), "/")
	if !publicBaseURLAllowRe.MatchString(clean) {
		return "", errors.New("normalized public base URL contains disallowed characters")
	}
	return clean, nil
}

// BuildBootstrapCommands renders safe 1-command enrollment instructions for all platforms.
func BuildBootstrapCommands(baseURL, rawToken string) (BootstrapCommands, error) {
	cleanURL, err := ValidatePublicBaseURL(baseURL)
	if err != nil {
		return BootstrapCommands{}, err
	}
	if !bootstrapTokenAllowRe.MatchString(rawToken) {
		return BootstrapCommands{}, errors.New("invalid bootstrap token characters")
	}
	return BootstrapCommands{
		Linux:   fmt.Sprintf("curl -fsSL '%s/bootstrap/install.sh' | sudo sh -s -- --token '%s'", cleanURL, rawToken),
		MacOS:   fmt.Sprintf("curl -fsSL '%s/bootstrap/install.sh' | sudo sh -s -- --token '%s'", cleanURL, rawToken),
		Windows: fmt.Sprintf("irm '%s/bootstrap/install.ps1' | iex; Install-Dabula -Token '%s'", cleanURL, rawToken),
		Docker:  fmt.Sprintf("curl -fsSLO '%s/bootstrap/docker-compose.yml' && DABULA_ENROLL_TOKEN='%s' docker compose up -d", cleanURL, rawToken),
		Android: fmt.Sprintf("Scan the QR code or open dabula://import?p=dabula1:<payload> in the Dabula Android app (token %s is for CLI/desktop/server enrollment)", rawToken),
	}, nil
}

// RenderInstallScript renders the hardened POSIX sh installer for Linux and macOS.
func RenderInstallScript(baseURL string) (string, error) {
	cleanURL, err := ValidatePublicBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(posixInstallScriptTemplate, "__DABULA_BASE_URL__", cleanURL), nil
}

// RenderPowerShellInstallScript renders the PowerShell installer for Windows amd64.
func RenderPowerShellInstallScript(baseURL string) (string, error) {
	cleanURL, err := ValidatePublicBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(powershellInstallScriptTemplate, "__DABULA_BASE_URL__", cleanURL), nil
}

// RenderDockerComposeYAML renders a generic Docker Compose service manifest with ulimits core=0.
func RenderDockerComposeYAML(baseURL string) (string, error) {
	cleanURL, err := ValidatePublicBaseURL(baseURL)
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(dockerComposeTemplate, "__DABULA_BASE_URL__", cleanURL), nil
}

const posixInstallScriptTemplate = `#!/bin/sh
set -eu

BASE_URL='__DABULA_BASE_URL__'
TOKEN="${DABULA_ENROLL_TOKEN:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --token)
      shift
      [ "$#" -gt 0 ] || { echo "missing value for --token" >&2; exit 1; }
      TOKEN="$1"
      ;;
    --token=*)
      TOKEN="${1#--token=}"
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 1
      ;;
  esac
  shift
done

case "$TOKEN" in
  ""|*[!A-Za-z0-9_-]*)
    echo "enrollment token missing or contains invalid characters" >&2
    exit 1
    ;;
esac

UNAME_S="$(uname -s)"
UNAME_M="$(uname -m)"

case "$UNAME_S" in
  Linux) OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) echo "unsupported OS: $UNAME_S" >&2; exit 1 ;;
esac

case "$UNAME_M" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "unsupported architecture: $UNAME_M" >&2; exit 1 ;;
esac

umask 077
TMPDIR_PATH="$(mktemp -d)"
cleanup() {
  rm -rf "$TMPDIR_PATH"
}
trap cleanup EXIT INT TERM

BIN_NAME="dabula-${OS}-${ARCH}"
SUMS_FILE="${TMPDIR_PATH}/SHA256SUMS"
BIN_TMP="${TMPDIR_PATH}/${BIN_NAME}"

curl -fsSL "${BASE_URL}/bootstrap/bin/SHA256SUMS" -o "$SUMS_FILE"
curl -fsSL "${BASE_URL}/bootstrap/bin/${OS}/${ARCH}" -o "$BIN_TMP"

EXPECTED_HASH="$(awk -v name="$BIN_NAME" '$2 == name || $2 == ("./" name) { print $1; exit }' "$SUMS_FILE")"
if [ -z "$EXPECTED_HASH" ]; then
  echo "missing SHA-256 entry for ${BIN_NAME}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_HASH="$(sha256sum "$BIN_TMP" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_HASH="$(shasum -a 256 "$BIN_TMP" | awk '{print $1}')"
else
  echo "neither sha256sum nor shasum is installed" >&2
  exit 1
fi

if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
  echo "SHA-256 verification failed for ${BIN_NAME}" >&2
  exit 1
fi

chmod 0755 "$BIN_TMP"
install -d -m 0755 /usr/local/bin
mv -f "$BIN_TMP" /usr/local/bin/dabula

ETC_DIR="/etc/nebula"
install -d -m 0700 "$ETC_DIR"

KEY_TMP="${TMPDIR_PATH}/node.key"
PUB_TMP="${TMPDIR_PATH}/node.pub"
if /usr/local/bin/dabula -keygen -out-key "$KEY_TMP" -out-pub "$PUB_TMP" >/dev/null 2>&1; then
  :
elif command -v nebula-cert >/dev/null 2>&1; then
  nebula-cert keygen -out-key "$KEY_TMP" -out-pub "$PUB_TMP"
else
  echo "unable to generate node keypair locally" >&2
  exit 1
fi

chmod 0600 "$KEY_TMP"
mv -f "$KEY_TMP" "${ETC_DIR}/node.key"

PUB_PEM="$(cat "$PUB_TMP")"
HOST_VAL="$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9._-' || true)"
[ -n "$HOST_VAL" ] || HOST_VAL="node"
REQ_JSON="${TMPDIR_PATH}/enroll.json"
RESP_JSON="${TMPDIR_PATH}/resp.json"

printf '{"token":"%s","public_key_pem":"%s","platform":"%s","hostname":"%s"}\n' \
  "$TOKEN" "$(printf '%s' "$PUB_PEM" | awk '{printf "%s\\n", $0}')" "$OS" "$HOST_VAL" > "$REQ_JSON"

curl -fsSL -X POST \
  -H 'Content-Type: application/json' \
  --data-binary "@${REQ_JSON}" \
  "${BASE_URL}/api/cp/enroll" -o "$RESP_JSON"

/usr/local/bin/dabula -enroll-apply "$RESP_JSON" -config-dir "$ETC_DIR"

if [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/dabula.service <<'EOF'
[Unit]
Description=Dabula Mesh VPN
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/dabula -config /etc/nebula/config.yaml
Restart=always
RestartSec=3
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now dabula.service
elif [ "$OS" = "darwin" ]; then
  cat > /Library/LaunchDaemons/com.dabula.nebula.plist <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.dabula.nebula</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/dabula</string>
    <string>-config</string>
    <string>/etc/nebula/config.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF
  chmod 0644 /Library/LaunchDaemons/com.dabula.nebula.plist
  launchctl bootstrap system /Library/LaunchDaemons/com.dabula.nebula.plist
fi

echo "Dabula enrolled and started successfully."
`

const powershellInstallScriptTemplate = `#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

function Install-Dabula {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Token
  )

  if ($Token -notmatch '^[A-Za-z0-9_-]+$') {
    throw 'Enrollment token contains invalid characters'
  }

  $BaseUrl = '__DABULA_BASE_URL__'
  $InstallDir = "$env:ProgramFiles\Nebula"
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

  $TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("dabula-" + [System.Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

  try {
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS'
    $BinPath = Join-Path $TmpDir 'dabula.exe'

    Invoke-WebRequest -Uri "$BaseUrl/bootstrap/bin/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/bootstrap/bin/windows/amd64" -OutFile $BinPath -UseBasicParsing

    $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match '(?:^|\s)\*?(?:\./)?dabula-windows-amd64\.exe$' } | Select-Object -First 1
    if (-not $ExpectedLine) {
      throw 'Missing SHA256SUMS entry for dabula-windows-amd64.exe'
    }
    $ExpectedHash = ($ExpectedLine -split '\s+')[0].ToLowerInvariant()
    $ActualHash = (Get-FileHash -Path $BinPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualHash -ne $ExpectedHash) {
      throw "SHA-256 verification failed: expected $ExpectedHash, got $ActualHash"
    }

    $TargetExe = Join-Path $InstallDir 'dabula.exe'
    Move-Item -Force $BinPath $TargetExe

    $KeyPath = Join-Path $InstallDir 'node.key'
    $PubPath = Join-Path $InstallDir 'node.pub'
    & $TargetExe -keygen -out-key $KeyPath -out-pub $PubPath
    if ($LASTEXITCODE -ne 0) {
      throw "dabula.exe -keygen failed with exit code $LASTEXITCODE"
    }
    & icacls $KeyPath /inheritance:r /grant:r "Administrators:F" "SYSTEM:F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "icacls failed for $KeyPath with exit code $LASTEXITCODE"
    }
    $PubPem = Get-Content -Raw $PubPath

    $Body = @{
      token          = $Token
      public_key_pem = $PubPem
      platform       = 'windows'
      hostname       = $env:COMPUTERNAME
    } | ConvertTo-Json -Compress

    $Resp = Invoke-RestMethod -Method Post -Uri "$BaseUrl/api/cp/enroll" -ContentType 'application/json' -Body $Body
    $RespPath = Join-Path $TmpDir 'enroll-response.json'
    $Resp | ConvertTo-Json -Depth 10 | Set-Content -Path $RespPath -Encoding UTF8
    & $TargetExe -enroll-apply $RespPath -config-dir $InstallDir
    if ($LASTEXITCODE -ne 0) {
      throw "dabula.exe -enroll-apply failed with exit code $LASTEXITCODE"
    }

    & $TargetExe -service install -config (Join-Path $InstallDir 'config.yaml')
    if ($LASTEXITCODE -ne 0) {
      throw "dabula.exe -service install failed with exit code $LASTEXITCODE"
    }
    Start-Service -Name 'Nebula' -ErrorAction SilentlyContinue
    Write-Host 'Dabula enrolled and Windows service installed.'
  } finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
  }
}
`

const dockerComposeTemplate = `services:
  dabula:
    image: ghcr.io/dabula/nebula:latest
    container_name: dabula-node
    restart: unless-stopped
    network_mode: host
    cap_add:
      - NET_ADMIN
    devices:
      - /dev/net/tun:/dev/net/tun
    ulimits:
      core:
        soft: 0
        hard: 0
    volumes:
      - /etc/nebula:/config
    environment:
      DABULA_CONTROL_PLANE_URL: "__DABULA_BASE_URL__"
      DABULA_ENROLL_TOKEN: "${DABULA_ENROLL_TOKEN:?DABULA_ENROLL_TOKEN is required}"
`
