# 1_driftnet-init.sh — Activate env, load credentials, and start the demo.
# Must be sourced so conda activate and exported vars survive into your shell.
#
# Usage:  source ./1_driftnet-init.sh
#
# Personal overrides go in .env.local (gitignored — never committed).
# See env.local.example for available variables.

# Detect direct execution (not sourced). Works for both bash and zsh.
if ( [[ -n "${BASH_VERSION:-}" ]] && [[ "${BASH_SOURCE[0]}" == "${0}" ]] ) || \
   ( [[ -n "${ZSH_VERSION:-}" ]] && [[ "${ZSH_EVAL_CONTEXT:-}" != *:file* ]] ); then
    echo ""
    echo "ERROR: This script must be sourced, not executed directly."
    echo ""
    echo "Usage:  source ./1_driftnet-init.sh"
    echo ""
    exit 1
fi

_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-${(%):-%x}}")" && pwd)"

export env_name=driftnet-demo-ui
conda activate $env_name

# --- Load personal overrides from .env.local (gitignored) ---
# This is the right place for: Keychain lookups, REQUESTS_CA_BUNDLE,
# DRIFTNET_API_TOKEN, API_PORT, UI_PORT, or any other machine-specific config.
_env_local="${_SCRIPT_DIR}/.env.local"
if [[ -f "${_env_local}" ]]; then
    # shellcheck source=/dev/null
    source "${_env_local}"
    echo ".env.local loaded."
fi

# --- Driftnet API token ---
# Priority: already exported > set by .env.local > UI sidebar at runtime
if [[ -n "${DRIFTNET_API_TOKEN:-}" ]]; then
    echo "DRIFTNET_API_TOKEN is set."
else
    echo "DRIFTNET_API_TOKEN not set — you can paste it into the UI after startup."
fi

# --- Corporate TLS proxy (REQUESTS_CA_BUNDLE) ---
# Only applied when set — users not behind a MITM proxy don't need this at all.
# Set it in .env.local, e.g.:
#   export REQUESTS_CA_BUNDLE=./CAs/cloudflare_warp.pem
if [[ -n "${REQUESTS_CA_BUNDLE:-}" ]]; then
    echo "REQUESTS_CA_BUNDLE: ${REQUESTS_CA_BUNDLE}"
fi

# --- Port selection with conflict detection ---
# Defaults: API on 8000, Streamlit UI on 8501.
# Override via API_PORT / UI_PORT in .env.local if those ports are taken.
_desired_api_port="${API_PORT:-8000}"
_desired_ui_port="${UI_PORT:-8501}"

_port_in_use() {
    # Returns 0 (true) if something is listening on the given TCP port.
    lsof -nP -iTCP:"$1" -sTCP:LISTEN &>/dev/null 2>&1
}

_find_free_port() {
    local port=$1
    local limit=$((port + 10))
    while [[ ${port} -lt ${limit} ]]; do
        if ! _port_in_use "${port}"; then
            echo "${port}"
            return 0
        fi
        port=$((port + 1))
    done
    return 1
}

_actual_api_port="$(_find_free_port "${_desired_api_port}")" || {
    echo ""
    echo "ERROR: Ports ${_desired_api_port}–$((${_desired_api_port} + 9)) are all in use."
    echo "       Set API_PORT in .env.local to an available port and try again."
    return 1
}

_actual_ui_port="$(_find_free_port "${_desired_ui_port}")" || {
    echo ""
    echo "ERROR: Ports ${_desired_ui_port}–$((${_desired_ui_port} + 9)) are all in use."
    echo "       Set UI_PORT in .env.local to an available port and try again."
    return 1
}

if [[ "${_actual_api_port}" != "${_desired_api_port}" ]]; then
    echo "Port ${_desired_api_port} in use — API will use port ${_actual_api_port} instead."
fi
if [[ "${_actual_ui_port}" != "${_desired_ui_port}" ]]; then
    echo "Port ${_desired_ui_port} in use — UI will use port ${_actual_ui_port} instead."
fi

# Make sure Streamlit points to the right API port.
export API_BASE_URL="http://localhost:${_actual_api_port}"

# Always run from the project root
cd "${_SCRIPT_DIR}"

echo ""
echo "Starting Driftnet demo — press Ctrl+C to stop both services."
echo "  API: http://localhost:${_actual_api_port}  (logs: tail -f /tmp/driftnet-api.log)"
echo "  UI:  http://localhost:${_actual_ui_port}"
echo ""

# Run both services in a subshell so the EXIT trap cleans up uvicorn when
# Streamlit exits (Ctrl+C). The subshell inherits all exported vars above.
(
    trap 'echo ""; echo "Stopping services..."; pkill -f "uvicorn api.main:app" 2>/dev/null || true' EXIT

    uvicorn api.main:app --reload --port "${_actual_api_port}" &>/tmp/driftnet-api.log &
    echo "FastAPI started  (pid $!)"

    # Wait for the API to be ready before opening Streamlit
    for i in $(seq 1 20); do
        curl -s "http://localhost:${_actual_api_port}/health" > /dev/null && break
        sleep 0.5
    done

    streamlit run ui/app.py --server.port "${_actual_ui_port}"
)
