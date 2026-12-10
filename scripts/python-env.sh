#!/bin/bash
# Source from build.sh after manifest verification. Never run as root.
[[ $EUID != 0 ]] || { echo 'Run build as an ordinary user' >&2; exit 1; }
ROOT=$(pwd -P)
if [[ -z ${ML_PYTHON:-} ]]; then
    VENV="$ROOT/.venv-build"
    if [[ ! -x "$VENV/bin/python" ]]; then
        python3 -m venv "$VENV" || { echo 'Install python3-venv (sudo apt install python3-venv), then retry.' >&2; exit 1; }
    fi
    ML_PYTHON="$VENV/bin/python"
    "$ML_PYTHON" -m pip install -r "$ROOT/ml/requirements.txt"
fi
ML_PYTHON=$(realpath -s "$ML_PYTHON")
"$ML_PYTHON" -m pip check
"$ML_PYTHON" -c 'import sys, sklearn, numpy, joblib; assert sklearn.__version__ == "1.8.0", "Expected scikit-learn 1.8.0"; print(sys.executable, "sklearn", sklearn.__version__, "numpy", numpy.__version__, "joblib", joblib.__version__)'
export ML_PYTHON
