# Publishing safe-pip to GitHub & PyPI

Step-by-step guide to go from local project → live on GitHub → published on PyPI.

---

## Step 1 — Create GitHub Repository

1. Go to https://github.com/new
2. Repository name: `safe-pip`
3. Description: `Python package security scanner — detects typosquats, CVEs, and malicious code before install`
4. Set to **Public**
5. Do NOT initialize with README (we have one)
6. Click **Create repository**

---

## Step 2 — Initialize Git Locally

Open CMD or PowerShell in your `safe_pip_v2` folder:

```bash
cd C:\Users\busup\Downloads\safe_pip_no_api_key\safe_pip_v2

# Initialize git
git init
git branch -M main

# Add your GitHub repo as remote (replace YOUR_USERNAME)
git remote add origin https://github.com/YOUR_USERNAME/safe-pip.git

# Stage all files
git add -A

# First commit
git commit -m "release: v1.0.0 — first stable release"

# Tag v1.0.0
git tag -a "v1.0.0" -m "safe-pip v1.0.0"

# Push to GitHub
git push -u origin main
git push origin v1.0.0
```

---

## Step 3 — Configure PyPI Trusted Publishing (no API token needed)

1. Create account at https://pypi.org/account/register/
2. Go to https://pypi.org/manage/account/publishing/
3. Add a new publisher:
   - PyPI project name: `safe-pip`
   - Owner: `YOUR_USERNAME`
   - Repository name: `safe-pip`
   - Workflow: `release.yml`
   - Environment: `pypi`
4. Click **Add**

---

## Step 4 — Create GitHub Environment

1. Go to your GitHub repo → **Settings** → **Environments**
2. Click **New environment**
3. Name: `pypi`
4. Click **Configure environment**
5. Add protection rule: require reviewers (optional but recommended)

---

## Step 5 — Push the Tag to Trigger Release

The `release.yml` workflow fires automatically when you push a `v*` tag:

```bash
# Tag is already created in Step 2
# If you need to re-tag:
git tag -d v1.0.0
git tag -a "v1.0.0" -m "safe-pip v1.0.0"
git push origin v1.0.0
```

GitHub Actions will:
1. ✅ Run all 605 tests
2. ✅ Build the wheel and sdist
3. ✅ Create a GitHub Release with changelog
4. ✅ Publish to PyPI

---

## Step 6 — Verify

After ~5 minutes:
- GitHub Release: `https://github.com/YOUR_USERNAME/safe-pip/releases/tag/v1.0.0`
- PyPI page: `https://pypi.org/project/safe-pip/`

Anyone can now install with:
```bash
pip install safe-pip
```

---

## Step 7 — Update README badges

Replace `safe-pip/safe-pip` in README.md with `YOUR_USERNAME/safe-pip`:

```bash
# Windows (PowerShell)
(Get-Content README.md) -replace 'safe-pip/safe-pip', 'YOUR_USERNAME/safe-pip' | Set-Content README.md
git add README.md
git commit -m "docs: update badge URLs"
git push
```
