#!/usr/bin/env bash
# safe-pip publish script — tag v1.0.0 and push to GitHub
set -e
VERSION="1.0.0"
echo "safe-pip v$VERSION — publish to GitHub + PyPI"
[ ! -f "pyproject.toml" ] && echo "Run from safe_pip_v2 directory" && exit 1
python -m pytest tests/ -q --tb=short
[ ! -d ".git" ] && git init && git branch -M main
git add -A
git commit -m "release: v$VERSION — first stable release"
git tag -a "v$VERSION" -m "safe-pip v$VERSION"
echo ""
echo "Push to GitHub:"
echo "  git remote add origin git@github.com:YOUR_USERNAME/safe-pip.git"
echo "  git push -u origin main && git push origin v$VERSION"
