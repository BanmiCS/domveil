#!/usr/bin/env bash
# Releases domveil 1.0.0. Without --execute it checks everything and only prints what it would do.
#
#   scripts/release-v1.0.0.sh                                    # the same as --dry-run
#   scripts/release-v1.0.0.sh --execute [--allow-age-exceptions]
#
# npm asks for the one-time password when it needs it. NPM_OTP is passed on if it is set, but such a code lasts about
# 30 seconds and the checks take minutes, so that is for codes that last longer.
#
# Every step looks first whether it is done already. If one fails, fix the cause and run the script again.
set -euo pipefail

VERSION=1.0.0
TAG="v$VERSION"
PACKAGE=domveil
REPO=BanmiCS/domveil
BRANCH=feat/v1.0-browser-to-shell
SITE=https://banmics.github.io/domveil/
NOTES="docs/releases/$TAG.md"
AGE_RULE_ENDS=2027-01-03

usage() { sed -n '2,11s/^# \{0,1\}//p' "$0"; }

execute=false
allow_age=false
wants_dry_run=false
for argument in "$@"; do
  case "$argument" in
    --execute) execute=true ;;
    --dry-run) wants_dry_run=true ;;
    --allow-age-exceptions) allow_age=true ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Unknown option: $argument" >&2; usage >&2; exit 2 ;;
  esac
done
if $execute && $wants_dry_run; then echo "--dry-run and --execute exclude each other" >&2; exit 2; fi

cd "$(dirname "$0")/.."
logs=$(mktemp -d "${TMPDIR:-/tmp}/domveil-release.XXXXXX")

heading() { printf '\n== %s\n' "$1"; }
pass() { printf '  ok     %s\n' "$1"; }
die() { printf '  FAIL   %s\n' "$1" >&2; exit 1; }

# What only matters for the real thing: it stops --execute, and a dry run lists it at the end.
blockers=()
block() {
  if $execute; then die "$1"; fi
  printf '  BLOCK  %s\n' "$1"
  blockers+=("$1")
}

# Runs a check with its output in a log, which is shown if it fails.
check() { # name, command...
  local name=$1 log started=$SECONDS
  shift
  log="$logs/${name//[^a-z0-9]/-}.log"
  if "$@" >"$log" 2>&1; then
    pass "$name ($((SECONDS - started)) s)"
  else
    printf '  FAIL   %s, see %s\n' "$name" "$log" >&2
    tail -n 25 "$log" >&2
    return 1
  fi
}

quoted() {
  local word
  for word in "$@"; do
    case "$word" in
      --otp=*) printf ' --otp=[hidden]' ;;
      *[!A-Za-z0-9@%+=:,./_-]*) printf " '%s'" "${word//\'/\'\\\'\'}" ;;
      *) printf ' %s' "$word" ;;
    esac
  done
}

# Prints a command that changes something outside, and runs it only with --execute.
run() {
  printf '  $%s\n' "$(quoted "$@")"
  if $execute; then "$@"; fi
}

### Checks

heading "Repository"
[ -z "$(git status --porcelain)" ] || die "the working tree is not clean"
pass "working tree clean"
branch=$(git branch --show-current)
[ "$branch" = "$BRANCH" ] || [ "$branch" = main ] || die "on branch '$branch', not on $BRANCH or main"
pass "on $branch at $(git rev-parse --short HEAD)"
for manifest in package.json packages/*/package.json packages/extension/static/manifest.json; do
  found=$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).version' "$manifest")
  [ "$found" = "$VERSION" ] || die "$manifest says $found, not $VERSION"
done
pass "version $VERSION everywhere"
[ -s "$NOTES" ] || die "$NOTES is missing"
[[ $(git remote get-url origin) =~ github\.com[:/]$REPO(\.git)?$ ]] || die "origin is not $REPO"
remote_main=$(git ls-remote origin refs/heads/main | cut -f1)
[ -n "$remote_main" ] || die "cannot read main on GitHub"
for base in "$remote_main" main; do
  git merge-base --is-ancestor "$base" HEAD 2>/dev/null || die "main has commits that are not in this branch: git fetch, then merge them first"
done
pass "main can be fast-forwarded"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  [ "$(git rev-parse "$TAG^{commit}")" = "$(git rev-parse HEAD)" ] || die "$TAG exists and points to another commit"
fi
pass "tag $TAG is free, or on this commit"

heading "Dependencies"
if grep -q '^minimumReleaseAgeExclude:' pnpm-workspace.yaml; then
  if [[ $(date +%F) < $AGE_RULE_ENDS ]]; then
    printf '  WARN   pnpm-workspace.yaml still exempts packages from the 7-day rule. They are all old enough on %s; then remove minimumReleaseAgeExclude.\n' "$AGE_RULE_ENDS"
  else
    printf '  WARN   minimumReleaseAgeExclude in pnpm-workspace.yaml is no longer needed. Remove it and commit that.\n'
  fi
  if $allow_age; then pass "age exceptions allowed by --allow-age-exceptions"; else block "age exceptions are still there: remove them, or pass --allow-age-exceptions"; fi
fi

heading "Accounts"
if gh auth status --hostname github.com >/dev/null 2>&1; then
  if [ "$(gh api "repos/$REPO" --jq .permissions.push 2>/dev/null)" = true ]; then pass "gh can write to $REPO"; else block "the active gh account cannot write to $REPO"; fi
else
  block "gh is not logged in: gh auth login"
fi
if user=$(npm whoami 2>/dev/null); then
  if npm owner ls "$PACKAGE" 2>/dev/null | cut -d' ' -f1 | grep -qxF "$user"; then pass "npm user $user owns $PACKAGE"; else block "npm user $user does not own $PACKAGE"; fi
else
  block "npm is not logged in: npm login"
fi

heading "Build and tests"
check install pnpm install --frozen-lockfile || exit 1
check build pnpm build || exit 1
# These do not get in each other's way. The browser tests measure time, so they run after them.
jobs=()
check typecheck pnpm typecheck & jobs+=($!)
check sec-audit pnpm run sec-audit & jobs+=($!)
check unit-tests pnpm test:unit & jobs+=($!)
failed=false
for job in "${jobs[@]}"; do wait "$job" || failed=true; done
if $failed; then exit 1; fi
check attack-tests pnpm exec playwright test || exit 1
check compat-tests pnpm exec playwright test --config=playwright.compat.config.ts || exit 1
check playground-tests pnpm exec playwright test --config=playwright.playground.config.ts || exit 1
[ -z "$(git status --porcelain)" ] || die "the build or the tests changed tracked files"
pass "working tree still clean"

### Release

if $execute; then heading "Releasing $TAG"; else heading "Plan: what --execute would run"; fi

latest_run() { # workflow, event, commit
  gh run list --repo "$REPO" --workflow "$1" --event "$2" --commit "$3" --limit 1 --json databaseId --jq '.[0].databaseId // empty'
}

watch_run() { # workflow, event, commit, a run from before that does not count
  local id=''
  for _ in $(seq 30); do
    id=$(latest_run "$1" "$2" "$3")
    if [ -n "$id" ] && [ "$id" != "${4:-}" ]; then break; fi
    id=''
    sleep 5
  done
  [ -n "$id" ] || die "$1 did not start"
  gh run watch "$id" --repo "$REPO" --exit-status --interval 15 >/dev/null || die "$1 failed: gh run view $id --repo $REPO --log-failed"
  pass "$1 is green"
}

echo "1. Merge and push main"
if [ "$branch" != main ]; then
  run git switch main
  run git merge --ff-only "$BRANCH"
fi
run git push origin main

echo "2. Wait for CI, since a version on npm cannot be taken back"
if $execute; then watch_run ci.yml push "$(git rev-parse HEAD)"; else echo "  (watch ci.yml for the pushed commit, stop if it fails)"; fi

echo "3. Tag"
if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then run git tag -a "$TAG" -m "domveil $VERSION"; fi
run git push origin "refs/tags/$TAG"

echo "4. Publish to npm"
otp=()
if [ -n "${NPM_OTP:-}" ]; then otp=("--otp=$NPM_OTP"); fi
if [ "$(npm view "$PACKAGE@$VERSION" version 2>/dev/null)" = "$VERSION" ]; then
  pass "$PACKAGE@$VERSION is on npm already"
else
  echo "  (in packages/mcp-proxy)"
  (cd packages/mcp-proxy && run npm publish --access public ${otp[@]+"${otp[@]}"})
fi

echo "5. Try the published package in an empty directory"
if $execute; then
  answer=''
  # The registry takes a moment to hand out a new version.
  for _ in $(seq 12); do
    answer=$(cd "$(mktemp -d "$logs/npx.XXXXXX")" && npx -y "$PACKAGE@$VERSION" --version 2>/dev/null) || true
    if [ "$answer" = "$VERSION" ]; then break; fi
    sleep 10
  done
  [ "$answer" = "$VERSION" ] || die "npx -y $PACKAGE@$VERSION --version did not answer $VERSION"
  pass "npx -y $PACKAGE@$VERSION --version says $answer"
else
  echo "  \$ cd \"\$(mktemp -d)\" && npx -y $PACKAGE@$VERSION --version    # has to say $VERSION"
fi

echo "6. Deprecate the old versions"
run npm deprecate "$PACKAGE@<$VERSION" "Upgrade to $VERSION — moved to github.com/$REPO" ${otp[@]+"${otp[@]}"}

echo "7. GitHub release"
if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
  pass "release $TAG is there already"
else
  run gh release create "$TAG" --repo "$REPO" --verify-tag --latest --title "domveil $TAG" --notes-file "$NOTES" dist/domveil-extension.zip
fi

echo "8. Playground"
pages=$(gh api "repos/$REPO/pages" --jq .build_type 2>/dev/null) || pages=''
case "$pages" in
  workflow) ;;
  legacy) run gh api --method PUT "repos/$REPO/pages" -f build_type=workflow ;;
  *) run gh api --method POST "repos/$REPO/pages" -f build_type=workflow ;;
esac
head=$(git rev-parse HEAD)
if $execute; then previous=$(latest_run pages.yml workflow_dispatch "$head"); fi
run gh workflow run pages.yml --repo "$REPO" --ref main
if $execute; then
  watch_run pages.yml workflow_dispatch "$head" "$previous"
  curl -fsS --retry 10 --retry-delay 6 --retry-all-errors "$SITE" | grep -q '<title>domveil playground' || die "$SITE does not show the playground"
  pass "$SITE is up"
else
  echo "  (watch pages.yml, then look for the playground at $SITE)"
fi

if $execute; then
  heading "Released $TAG"
  exit 0
fi

heading "Dry run finished, nothing was changed"
if [ "${#blockers[@]}" -eq 0 ]; then
  echo "  Ready: $0 --execute$($allow_age && echo ' --allow-age-exceptions')"
else
  echo "  Every local check passed. --execute would still stop at:"
  printf '  - %s\n' "${blockers[@]}"
fi
