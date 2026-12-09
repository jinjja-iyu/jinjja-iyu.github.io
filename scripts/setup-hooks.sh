#!/bin/sh
# 로컬 git 훅(.githooks)을 켠다. 저장소마다 한 번만 실행하면 된다.
# git config는 이 저장소에만 적용되고, 원격에는 올라가지 않는다.
set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

chmod +x .githooks/pre-commit .githooks/commit-msg 2>/dev/null || true
git config core.hooksPath .githooks

echo "core.hooksPath = $(git config --get core.hooksPath)"
echo "확인: python3 scripts/pii_guard.py files --all --repo ."
echo "끄기: git config --unset core.hooksPath"
