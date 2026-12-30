#!/usr/bin/env bash
#
# Recreates third_party/sleigh and third_party/ghidra from upstream sources.
#
# The script clones lifting-bits/sleigh at a pinned commit and Ghidra at the
# release that this commit pins, applies the lifting-bits/sleigh patches to the
# Ghidra sources, and copies the parts that Capibara builds into third_party/.
# Run it from anywhere inside the repository. It needs git and network access.
#
# To update the vendored sources, change the pinned values below, run the
# script, build, run the tests, and update third_party/README.md.

set -euo pipefail

readonly SLEIGH_REPO="https://github.com/lifting-bits/sleigh.git"
readonly SLEIGH_COMMIT="204c77cc90733b2b23f1548c8536940daa7ff847"

readonly GHIDRA_REPO="https://github.com/NationalSecurityAgency/ghidra.git"
readonly GHIDRA_TAG="Ghidra_12.2_build"
readonly GHIDRA_COMMIT="8ca9077040cc43cd790babcfccf19475622a3e9a"

# Processors whose specifications Capibara compiles.
readonly PROCESSORS=("AARCH64" "x86")

# Paths in the Ghidra repository that Capibara uses, apart from processors.
readonly GHIDRA_PATHS=(
  "LICENSE"
  "NOTICE"
  "licenses/Apache_License_2.0.txt"
  "Ghidra/application.properties"
  "Ghidra/Features/Decompiler/src/decompile/cpp"
  # Platform data: functions that never return and Linux system call numbers.
  "Ghidra/Features/Base/certification.manifest"
  "Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn"
  "Ghidra/Features/Base/data/PEFunctionsThatDoNotReturn"
  "Ghidra/Features/Base/data/x64_linux_syscall_numbers"
  "Ghidra/Features/Base/data/x86_linux_syscall_numbers"
)

# Paths in the lifting-bits/sleigh repository that Capibara doesn't need.
readonly SLEIGH_EXCLUDES=(".agents" ".devcontainer" ".github")

root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

echo "Cloning lifting-bits/sleigh at ${SLEIGH_COMMIT}."
git init --quiet "${work}/sleigh"
git -C "${work}/sleigh" fetch --quiet --depth 1 "${SLEIGH_REPO}" "${SLEIGH_COMMIT}"
git -C "${work}/sleigh" checkout --quiet FETCH_HEAD

# The pinned Ghidra release must match the one that lifting-bits/sleigh pins.
setup="${work}/sleigh/src/setup-ghidra-source.cmake"
pinned_version="$(sed -n 's/^set(ghidra_version "\(.*\)")$/\1/p' "${setup}" | head -n 1)"
if [[ "Ghidra_${pinned_version}_build" != "${GHIDRA_TAG}" ]]; then
  echo "lifting-bits/sleigh pins Ghidra ${pinned_version}, not ${GHIDRA_TAG}." >&2
  exit 1
fi

# Apply exactly the stable patches that the CMake build lists, in its order.
mapfile -t patches < <(grep -o 'patches/stable/[^"]*\.patch' "${setup}")
if [[ ${#patches[@]} -eq 0 ]]; then
  echo "Found no stable patches in ${setup}." >&2
  exit 1
fi

echo "Cloning Ghidra at ${GHIDRA_TAG}."
sparse=("${GHIDRA_PATHS[@]}")
for processor in "${PROCESSORS[@]}"; do
  sparse+=("Ghidra/Processors/${processor}")
done
git -c advice.detachedHead=false clone --quiet --depth 1 --branch "${GHIDRA_TAG}" --filter=blob:none \
  --sparse "${GHIDRA_REPO}" "${work}/ghidra"
git -C "${work}/ghidra" sparse-checkout set --no-cone \
  "${sparse[@]/#//}" "/Ghidra/Features/Decompiler/src/decompile/"
actual_commit="$(git -C "${work}/ghidra" rev-parse HEAD)"
if [[ "${actual_commit}" != "${GHIDRA_COMMIT}" ]]; then
  echo "${GHIDRA_TAG} is ${actual_commit}, expected ${GHIDRA_COMMIT}." >&2
  exit 1
fi

echo "Applying ${#patches[@]} patches from lifting-bits/sleigh."
for patch in "${patches[@]}"; do
  git -C "${work}/ghidra" -c user.name=vendor -c user.email=vendor@localhost \
    am --quiet --ignore-space-change --ignore-whitespace --no-gpg-sign \
    "${work}/sleigh/src/${patch}"
done

echo "Copying sources into third_party/."
rm -rf "${root}/third_party/sleigh" "${root}/third_party/ghidra"
mkdir -p "${root}/third_party/sleigh" "${root}/third_party/ghidra"

git -C "${work}/sleigh" archive --format=tar HEAD \
  | tar -x -C "${root}/third_party/sleigh"
for exclude in "${SLEIGH_EXCLUDES[@]}"; do
  rm -rf "${root}/third_party/sleigh/${exclude}"
done

copy_ghidra_path() {
  local path="$1"
  mkdir -p "${root}/third_party/ghidra/$(dirname "${path}")"
  cp -R "${work}/ghidra/${path}" "${root}/third_party/ghidra/${path}"
}
for path in "${GHIDRA_PATHS[@]}"; do
  copy_ghidra_path "${path}"
done
for processor in "${PROCESSORS[@]}"; do
  copy_ghidra_path "Ghidra/Processors/${processor}/Module.manifest"
  copy_ghidra_path "Ghidra/Processors/${processor}/certification.manifest"
  copy_ghidra_path "Ghidra/Processors/${processor}/data/languages"
  copy_ghidra_path "Ghidra/Processors/${processor}/data/patterns"
done

# The Apache License asks that changed files say so. Each vendored file that
# a patch changed starts with a comment that names the patches.
declare -A changed_by=()
for patch in "${patches[@]}"; do
  while read -r file; do
    changed_by["${file}"]+=" $(basename "${patch}")"
  done < <(sed -n 's|^+++ b/||p' "${work}/sleigh/src/${patch}")
done
marked=0
for file in "${!changed_by[@]}"; do
  target="${root}/third_party/ghidra/${file}"
  # Files that Capibara doesn't vendor, such as tests, need no notice.
  [[ -f "${target}" ]] || continue
  case "${file}" in
    *.c | *.cc | *.h | *.hh | *.l | *.y) ;;
    *)
      echo "Don't know how to mark ${file} as changed." >&2
      exit 1
      ;;
  esac
  {
    echo "/*"
    echo " * Changed for Capibara: scripts/vendor-sleigh.sh applied these patches of"
    echo " * lifting-bits/sleigh to this file of Ghidra (${GHIDRA_TAG}):"
    for name in ${changed_by["${file}"]}; do
      echo " *   ${name}"
    done
    echo " * third_party/README.md describes the changes."
    echo " */"
    cat "${target}"
  } > "${target}.marked"
  mv "${target}.marked" "${target}"
  marked=$((marked + 1))
done
echo "Marked ${marked} changed files."

echo "Done. Vendored lifting-bits/sleigh ${SLEIGH_COMMIT} and ${GHIDRA_TAG}."
