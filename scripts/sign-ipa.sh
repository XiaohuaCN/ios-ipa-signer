#!/bin/bash
set -euo pipefail

INPUT_IPA="${1:?usage: sign-ipa.sh input.ipa [output.ipa]}"
OUTPUT_IPA="${2:-signed.ipa}"
: "${IOS_P12_BASE64:?Missing IOS_P12_BASE64 secret}"
: "${IOS_P12_PASSWORD:?Missing IOS_P12_PASSWORD secret}"
: "${IOS_MOBILEPROVISION_BASE64:?Missing IOS_MOBILEPROVISION_BASE64 secret}"
command -v zsign >/dev/null 2>&1 || {
  echo 'zsign is required to sign LCSign-modified IPA files' >&2
  exit 1
}

WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

printf '%s' "$IOS_P12_BASE64" | base64 --decode > "$WORK/cert.p12"
printf '%s' "$IOS_MOBILEPROVISION_BASE64" | base64 --decode > "$WORK/profile.mobileprovision"

# Reject mismatched material before invoking the signer. Neither the private key
# nor its password is printed, persisted, or added to the repository.
if ! /usr/bin/openssl pkcs12 -in "$WORK/cert.p12" -passin env:IOS_P12_PASSWORD -noout >/dev/null 2>&1; then
  echo 'P12 validation failed: the uploaded file and P12 password do not match' >&2
  exit 1
fi

mkdir -p "$(dirname "$OUTPUT_IPA")"

# Read the root bundle identifier with Apple's plist parser before zsign opens
# the binary plist. zsign's internal UTF-16 reader does not combine surrogate
# pairs, so non-BMP characters such as emoji can become a different identifier
# inside the Mach-O CodeDirectory even though Info.plist still looks correct.
BUNDLE_PLIST_ENTRY="$(LC_ALL=C unzip -Z1 "$INPUT_IPA" | LC_ALL=C awk -F/ '$1 == "Payload" && $2 ~ /\.app$/ && $3 == "Info.plist" && !found { print; found=1 }')"
[ -n "$BUNDLE_PLIST_ENTRY" ] || {
  echo 'Unable to locate the root app Info.plist in the IPA' >&2
  exit 1
}
unzip -p "$INPUT_IPA" "$BUNDLE_PLIST_ENTRY" > "$WORK/input-Info.plist"
BUNDLE_ID="$(plutil -extract CFBundleIdentifier raw -o - "$WORK/input-Info.plist")"
[ -n "$BUNDLE_ID" ] || {
  echo 'Unable to read CFBundleIdentifier from the root app Info.plist' >&2
  exit 1
}

# zsign follows the same nested-code model as LCSign: injected dylibs and
# frameworks are signed as code objects without inheriting the root app's
# entitlements, while app/extension bundles receive the provisioning profile.
#
# Enable iOS Files integration. zsign intentionally rewrites Info.plist while
# applying this setting; both binary and XML plist formats are valid to iOS.
# Passing -b is still avoided for ordinary bundle IDs because it is unnecessary.
# Non-ASCII IDs need -b because zsign otherwise mishandles UTF-16 surrogate
# pairs (notably emoji) while building the CodeDirectory.
ZSIGN_ARGS=(
  -f
  -z 9
  -S
  -k "$WORK/cert.p12"
  -p "$IOS_P12_PASSWORD"
  -m "$WORK/profile.mobileprovision"
  -o "$OUTPUT_IPA"
)

if LC_ALL=C printf '%s' "$BUNDLE_ID" | LC_ALL=C grep -q '[^[:print:]]'; then
  echo 'Using explicit bundle ID for non-ASCII Bundle ID compatibility'
  ZSIGN_ARGS+=( -b "$BUNDLE_ID" )
else
  echo 'Enabled Files app access (document browser and file sharing)'
fi

zsign "${ZSIGN_ARGS[@]}" "$INPUT_IPA"

[ -s "$OUTPUT_IPA" ] || {
  echo 'zsign did not create a signed IPA' >&2
  exit 1
}

verify_output() {
  /usr/bin/unzip -tqq "$OUTPUT_IPA" || return 1
  /usr/bin/ditto -x -k "$OUTPUT_IPA" "$WORK/verify" || return 1
  local apps=("$WORK/verify/Payload/"*.app)
  [[ ${#apps[@]} -eq 1 && -d "${apps[0]}" && ! -L "${apps[0]}" ]] || return 1
  local app="${apps[0]}"
  [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$app/Info.plist")" == "$BUNDLE_ID" ]] || return 1
  /usr/bin/cmp -s "$WORK/profile.mobileprovision" "$app/embedded.mobileprovision" || return 1
  /usr/bin/codesign --verify --deep --all-architectures "$app" || return 1
  # iOS resource seals can treat embedded libraries as ordinary files.
  /usr/bin/find "$app" \( -type f -iname '*.dylib' -o -type d \( -name '*.framework' -o -name '*.appex' -o -name '*.app' \) \) -print0 > "$WORK/nested" || return 1
  local item
  while IFS= read -r -d '' item; do
    [[ "$item" == "$app" ]] && continue
    /usr/bin/codesign --verify --all-architectures "$item" || return 1
  done < "$WORK/nested"
  /usr/bin/codesign -d --extract-certificates="$WORK/leaf" "$app" || return 1
  /usr/bin/openssl x509 -inform DER -in "$WORK/leaf0" -checkend 0 -noout || return 1
  /usr/bin/security cms -D -i "$app/embedded.mobileprovision" -o "$WORK/profile.plist" || return 1
  python3 - "$WORK/profile.plist" "$WORK/leaf0" <<'PY'
import datetime
import pathlib
import plistlib
import sys
profile = plistlib.loads(pathlib.Path(sys.argv[1]).read_bytes())
if profile['ExpirationDate'] <= datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None):
    sys.exit(1)
if pathlib.Path(sys.argv[2]).read_bytes() not in profile['DeveloperCertificates']:
    sys.exit(1)
PY
}

if ! verify_output >/dev/null 2>&1; then
  rm -f -- "$OUTPUT_IPA"
  exit 86
fi
echo "Signed archive verified"
