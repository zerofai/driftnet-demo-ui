#!/usr/bin/env bash
# 0_setup.sh — First-time environment setup for driftnet-demo-ui.
# Run once before using 1_driftnet-init.sh.
#
# Usage: bash 0_setup.sh

set -euo pipefail

ENV_NAME="driftnet-demo-ui"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> Checking for conda..."
if ! command -v conda &>/dev/null; then
    echo ""
    echo "ERROR: conda not found."
    echo ""
    echo "Install Miniconda or Anaconda, then re-run this script."
    echo "See README.md -> Prerequisites for details."
    echo ""
    echo "  Miniconda: https://docs.conda.io/en/latest/miniconda.html"
    exit 1
fi
echo "    $(conda --version)"

echo ""
echo "==> Detecting architecture..."
ARCH="$(uname -m)"
echo "    uname -m: ${ARCH}"
if [[ "${ARCH}" == "arm64" ]]; then
    echo "    Apple Silicon detected — forcing native ARM64 conda packages."
    export CONDA_SUBDIR=osx-arm64
fi

echo ""
echo "==> Setting up conda env '${ENV_NAME}'..."
if conda env list | awk '{print $1}' | grep -qx "${ENV_NAME}"; then
    echo "    Env '${ENV_NAME}' already exists — skipping creation."
    if [[ "${ARCH}" == "arm64" ]]; then
        echo "    Pinning existing env to osx-arm64 (in case it was created as x86_64)..."
        conda run -n "${ENV_NAME}" conda config --env --set subdir osx-arm64
    fi
else
    echo "    Creating new env '${ENV_NAME}'..."
    conda create -n "${ENV_NAME}" python -y
    if [[ "${ARCH}" == "arm64" ]]; then
        conda run -n "${ENV_NAME}" conda config --env --set subdir osx-arm64
    fi
fi

echo ""
echo "==> Installing pip dependencies into '${ENV_NAME}'..."
conda run -n "${ENV_NAME}" pip install -r "${SCRIPT_DIR}/requirements.txt"

# --- CAs directory ---
# Stores CA bundles for corporate TLS proxies. PEM files are gitignored.
mkdir -p "${SCRIPT_DIR}/CAs"
touch "${SCRIPT_DIR}/CAs/.gitkeep"

# Opportunistic copy: CA bundles are committed to CAs/ and will be present after
# a normal clone. This block only matters when adding a new bundle that exists at
# ../../ but hasn't been committed yet — it copies it in so you can git add it.
echo ""
echo "==> Checking for CA bundles..."
_ca_found=0
for _ca_name in "cloudflare_warp.pem"; do
    _ca_src="${SCRIPT_DIR}/../../${_ca_name}"
    _ca_dst="${SCRIPT_DIR}/CAs/${_ca_name}"
    if [[ -f "${_ca_src}" ]]; then
        _ca_found=$((_ca_found + 1))
        if [[ ! -f "${_ca_dst}" ]]; then
            cp "${_ca_src}" "${_ca_dst}"
            echo "    Copied ${_ca_name} to CAs/${_ca_name}"
        else
            echo "    CAs/${_ca_name} already present."
        fi
    fi
done
if [[ ${_ca_found} -eq 0 ]]; then
    echo "    None found at ../../ — place PEM files in CAs/ manually if needed."
else
    echo "    Uncomment REQUESTS_CA_BUNDLE in .env.local to activate the one you need."
fi

# --- .env.local setup ---
echo ""
if [[ -f "${SCRIPT_DIR}/.env.local" ]]; then
    echo "==> .env.local already exists — keeping existing configuration."
else
    echo "==> No .env.local found."
    read -r -p "    Create one from env.local.example now? [Y/n] " _yn
    case "${_yn:-Y}" in
        [Yy]*|"")
            cp "${SCRIPT_DIR}/env.local.example" "${SCRIPT_DIR}/.env.local"
            echo "    Created .env.local"
            echo "    Edit it to add your Driftnet token and any other settings."
            ;;
        *)
            echo "    Skipped. Create it later with: cp env.local.example .env.local"
            ;;
    esac
fi

echo ""
echo "==> Setup complete."
echo ""
echo "Next steps:"
echo "  1. Edit .env.local to add your Driftnet API token (optional — can also be set via the UI)."
echo "  2. Start the app:"
echo "       source ./1_driftnet-init.sh"
