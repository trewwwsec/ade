#!/bin/bash
echo "Installing ADE and dependencies..."
echo ""

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Ask user which package manager to use
echo -e "${BLUE}Which Python package manager would you like to use?${NC}"
echo "  1) pipx"
echo "  2) uv"
echo ""
read -p "Enter your choice [1/2]: " choice

case $choice in
    1)
        PKG_MANAGER="pipx"
        ;;
    2)
        PKG_MANAGER="uv"
        ;;
    *)
        echo -e "${YELLOW}Invalid choice, defaulting to pipx${NC}"
        PKG_MANAGER="pipx"
        ;;
esac

echo ""
echo -e "${BLUE}Using $PKG_MANAGER for package installation${NC}"

# Detect Python version and handle compatibility
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
PYTHON_MAJOR=$(echo "$PYTHON_VERSION" | cut -d. -f1)
PYTHON_MINOR=$(echo "$PYTHON_VERSION" | cut -d. -f2)

# Check if Python version is 3.14 or higher (PyO3 compatibility issue)
USE_PYTHON_313=false
if [ "$PYTHON_MAJOR" -ge 3 ] && [ "$PYTHON_MINOR" -ge 14 ]; then
    echo -e "${YELLOW}⚠ Python $PYTHON_VERSION detected. Some packages require Python ≤3.13 for PyO3 compatibility.${NC}"
    if [ "$PKG_MANAGER" = "uv" ]; then
        echo -e "${BLUE}  → Will use --python 3.13 for package installations${NC}"
        USE_PYTHON_313=true
    else
        echo -e "${BLUE}  → Setting PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1${NC}"
    fi
    export PYO3_USE_ABI3_FORWARD_COMPATIBILITY=1
fi
echo ""

configure_pipx_path() {
    pipx ensurepath &>/dev/null || true
    user_base=$(python3 -m site --user-base 2>/dev/null)
    pipx_bin_dir="${PIPX_BIN_DIR:-}"
    if [ -z "$pipx_bin_dir" ] && command -v pipx &>/dev/null; then
        pipx_bin_dir=$(pipx environment --value PIPX_BIN_DIR 2>/dev/null)
    fi
    pipx_bin_dir="${pipx_bin_dir:-$HOME/.local/bin}"
    if [ -n "$user_base" ]; then
        export PATH="$pipx_bin_dir:$user_base/bin:$HOME/.local/bin:$PATH"
    else
        export PATH="$pipx_bin_dir:$HOME/.local/bin:$PATH"
    fi
}


# Function to check and install pipx
ensure_pipx() {
    if command -v pipx &>/dev/null; then
        configure_pipx_path
        echo -e "${GREEN}✓ pipx is already installed${NC}"
        return 0
    fi
    
    echo -e "${BLUE}→ Installing pipx...${NC}"
    if command -v brew &>/dev/null; then
        brew install pipx &>/dev/null && pipx ensurepath &>/dev/null
    elif command -v apt &>/dev/null; then
        sudo apt update &>/dev/null && sudo apt install -y pipx &>/dev/null && pipx ensurepath &>/dev/null
    else
        python3 -m pip install --user pipx &>/dev/null && python3 -m pipx ensurepath &>/dev/null
    fi

    configure_pipx_path
    
    if command -v pipx &>/dev/null; then
        echo -e "${GREEN}✓ pipx installed successfully${NC}"
    else
        echo -e "${RED}✗ Failed to install pipx${NC}"
        exit 1
    fi
}

configure_uv_path() {
    uv_install_dir="${UV_INSTALL_DIR:-$HOME/.local/bin}"
    export PATH="$uv_install_dir:$PATH"

    uv_tool_bin=""
    if command -v uv &>/dev/null; then
        uv_tool_bin=$(uv tool dir --bin 2>/dev/null)
    fi
    uv_tool_bin="${uv_tool_bin:-${UV_TOOL_BIN_DIR:-$HOME/.local/bin}}"
    export PATH="$uv_tool_bin:$PATH"
}


# Function to check and install uv
ensure_uv() {
    if command -v uv &>/dev/null; then
        configure_uv_path
        echo -e "${GREEN}✓ uv is already installed${NC}"
        return 0
    fi
    
    echo -e "${BLUE}→ Installing uv...${NC}"
    if curl -LsSf https://astral.sh/uv/install.sh | sh &>/dev/null; then
        configure_uv_path
        if command -v uv &>/dev/null; then
            echo -e "${GREEN}✓ uv installed successfully${NC}"
        else
            echo -e "${RED}✗ Failed to install uv (not found in PATH)${NC}"
            exit 1
        fi
    else
        echo -e "${RED}✗ Failed to install uv${NC}"
        exit 1
    fi
}

# Ensure the non-Python host probe dependency is available.
ensure_nmap() {
    if command -v nmap &>/dev/null; then
        echo -e "${GREEN}✓ nmap is already installed${NC}"
        return 0
    fi

    echo -e "${BLUE}→ Installing nmap...${NC}"
    if command -v brew &>/dev/null; then
        brew install nmap &>/dev/null
    elif command -v apt &>/dev/null; then
        sudo apt update &>/dev/null && sudo apt install -y nmap &>/dev/null
    else
        echo -e "${RED}✗ nmap is required, and no supported system package manager was found.${NC}"
        return 1
    fi

    if command -v nmap &>/dev/null; then
        echo -e "${GREEN}✓ nmap installed successfully${NC}"
        return 0
    fi

    echo -e "${RED}✗ nmap is required but installation failed.${NC}"
    return 1
}

if ! ensure_nmap; then
    exit 1
fi
echo ""

# Ensure the selected package manager is installed
if [ "$PKG_MANAGER" = "pipx" ]; then
    ensure_pipx
else
    ensure_uv
fi
echo ""

# Function to check if a package is installed
is_package_installed() {
    local package=$1
    if [ "$PKG_MANAGER" = "pipx" ]; then
        pipx list 2>/dev/null |
            grep -Eq "^[[:space:]]*package[[:space:]]+$package([[:space:],]|$)"
    else
        uv tool list 2>/dev/null |
            grep -Eq "^[[:space:]]*$package([[:space:]]|$)"
    fi
}

# Function to install a package
install_package() {
    local package=$1
    local install_source=$2
    
    if is_package_installed "$package"; then
        echo -e "${YELLOW}⊙ $package is already installed, skipping${NC}"
        return 0
    fi
    
    echo -e "${BLUE}→ Installing $package...${NC}"
    if [ "$PKG_MANAGER" = "pipx" ]; then
        if pipx install "$install_source" &>/dev/null; then
            echo -e "${GREEN}✓ $package installed successfully${NC}"
        else
            echo -e "${RED}✗ Failed to install $package${NC}"
            return 1
        fi
    else
        local uv_cmd="uv tool install --link-mode copy"
        if [ "$USE_PYTHON_313" = "true" ]; then
            uv_cmd="uv tool install --link-mode copy --python 3.13"
        fi
        if $uv_cmd "$install_source" &>/dev/null; then
            echo -e "${GREEN}✓ $package installed successfully${NC}"
        else
            echo -e "${RED}✗ Failed to install $package${NC}"
            return 1
        fi
    fi
}

export -f install_package
export -f is_package_installed
export PKG_MANAGER USE_PYTHON_313 PYO3_USE_ABI3_FORWARD_COMPATIBILITY GREEN RED YELLOW BLUE NC

# Install packages in parallel and retain every child status.
pids=()
install_package "netexec" "git+https://github.com/Pennyw0rth/NetExec" & pids+=($!)
install_package "certipy-ad" "certipy-ad" & pids+=($!)
install_package "bloodyad" "bloodyAD" & pids+=($!)
install_package "impacket" "impacket" & pids+=($!)
install_package "bloodhound-ce" "bloodhound-ce" & pids+=($!)

dependency_failure=0
for pid in "${pids[@]}"; do
    if ! wait "$pid"; then
        dependency_failure=1
    fi
done

if [ "$dependency_failure" -ne 0 ]; then
    echo -e "${RED}Dependency installation failed; ADE was not installed.${NC}"
    exit 1
fi

echo ""
echo -e "${BLUE}Installing ADE from the current checkout${NC}"
if ! install_package "ade" "."; then
    echo -e "${RED}ADE installation failed.${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}Installation complete!${NC}"
