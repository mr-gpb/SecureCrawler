#!/usr/bin/env bash
set -u
cd -- "$(dirname -- "${BASH_SOURCE[0]}")" || exit 2

safe_python() {
  "$@" -c 'import sys; assert sys.version_info >= (3,10)' >/dev/null 2>&1
}

choose_python() {
  PY_CMD=()
  if command -v python3 >/dev/null 2>&1 && safe_python python3; then
    PY_CMD=(python3)
  elif command -v python >/dev/null 2>&1 && safe_python python; then
    PY_CMD=(python)
  elif command -v py >/dev/null 2>&1 && safe_python py -3; then
    PY_CMD=(py -3)
  fi
  [[ ${#PY_CMD[@]} -gt 0 ]]
}

if ! choose_python; then
  echo "Python 3.10 or newer was not found."
  if command -v apt-get >/dev/null 2>&1; then
    read -r -p "Install Python and its virtual-environment support through your trusted distribution repository? [yes/no]: " permission
    if [[ "$permission" == "yes" ]]; then
      if [[ "$(id -u)" == "0" ]]; then
        apt-get update && apt-get install -y python3 python3-venv
      else
        sudo apt-get update && sudo apt-get install -y python3 python3-venv
      fi
    fi
  elif command -v dnf >/dev/null 2>&1; then
    read -r -p "Install Python through your trusted distribution repository? [yes/no]: " permission
    if [[ "$permission" == "yes" ]]; then
      if [[ "$(id -u)" == "0" ]]; then dnf install -y python3 python3-pip; else sudo dnf install -y python3 python3-pip; fi
    fi
  fi
  if ! choose_python; then
    echo "Install Python 3.10+ from your official distribution repository or python.org, then run this launcher again. On Windows, Start_SecureCrawler.bat can guide the installation."
    exit 2
  fi
fi

"${PY_CMD[@]}" setup_and_run.py
result=$?
echo "Results are saved in the SecureCrawler_Results folder beside this launcher."
exit "$result"
