// What package managers, test runners and build tools are about to do. A package runs its own scripts as soon as it is
// installed, and a build runs whatever its files say.
import { INTERPRETER, programName } from './programs.js';
import type { Word } from './shell.js';

export interface PackageUse {
  /** Fetches packages by name or address, installs what a manifest lists, or changes where packages come from. */
  readonly kind: 'named' | 'manifest' | 'registry';
  /** For the message. Names no package. */
  readonly what: string;
  /** Packages on this machine, and lists of packages, relative to the working directory. */
  readonly files: readonly string[];
}

export interface PackageOptions {
  /** Whether a program or package is there already, so that npx fetches nothing. Without it, well-known tools pass. */
  readonly isInstalled?: (name: string) => boolean;
  readonly mayTalkTo: (url: string) => boolean;
}

interface Manager {
  readonly names: RegExp;
  /** What follows are packages. Without any, it installs what the manifest lists. */
  readonly adds: RegExp;
  /** Fetch something even if nothing is named, or never take a name. */
  readonly syncs?: RegExp;
  /** Options that take a value. */
  readonly values: RegExp;
}

const REGISTRY = /^(?:--registry|--@[^:]+:registry|--userconfig|--globalconfig|--index-url|--extra-index-url|--index|--default-index|--find-links|--proxy|--https-proxy|--trusted-host|--source|--channel)$/;
const NODE_VALUES = /^(?:-C|-F|-w|--(?:dir|filter|workspace|prefix|cwd|modules-folder|registry|userconfig|globalconfig|cache|loglevel|tag|omit|include|store-dir|virtual-store-dir|reporter))$/;
const PIP_VALUES = /^(?:-r|-c|-i|-f|-t|-e|--(?:requirement|constraint|index-url|extra-index-url|find-links|target|editable|python|prefix|root|cache-dir|proxy|trusted-host|platform|python-version|only-binary|no-binary|src|log|index|default-index|directory|project|group|extra|optional|package))$/;

const MANAGERS: readonly Manager[] = [
  { names: /^(?:npm|cnpm|tnpm)$/, adds: /^(?:i|in|ins|inst|insta|instal|install|isnt|isnta|isntal|isntall|add|install-test|it|link|ln)$/, syncs: /^(?:ci|clean-install|ic|install-clean|isntall-clean|install-ci-test|cit|clean-install-test|sit|update|up|upgrade|udpate)$/, values: NODE_VALUES },
  { names: /^(?:pnpm|yarn|bun)$/, adds: /^(?:i|install|add|a|link)$/, syncs: /^(?:ci|update|up|upgrade|fetch|import)$/, values: NODE_VALUES },
  { names: /^pip[\d.]*$/, adds: /^(?:install|download|wheel)$/, values: PIP_VALUES },
  { names: /^(?:uv|poetry|pdm|rye|hatch|pipenv)$/, adds: /^(?:add|install)$/, syncs: /^(?:sync|lock|update|upgrade)$/, values: PIP_VALUES },
  { names: /^pipx$/, adds: /^(?:install|run|inject|upgrade)$/, values: PIP_VALUES },
  { names: /^(?:conda|mamba|micromamba)$/, adds: /^(?:install|create|update)$/, values: /^(?:-n|-p|-c|-f|--(?:name|prefix|channel|file))$/ },
  { names: /^cargo$/, adds: /^(?:install|add|binstall)$/, syncs: /^(?:fetch|update)$/, values: /^(?:-p|--(?:version|features|index|registry|path|root|package|branch|tag|rev|manifest-path))$/ },
  { names: /^gem$/, adds: /^(?:install|i|update)$/, values: /^(?:-v|-s|-i|--(?:version|source|install-dir))$/ },
  { names: /^bundle$/, adds: /^add$/, syncs: /^(?:install|update)$/, values: /^--(?:source|git|group|version|path|jobs)$/ },
  { names: /^composer$/, adds: /^(?:require|create-project)$/, syncs: /^(?:install|update)$/, values: /^(?:-d|--(?:working-dir|repository))$/ },
  { names: /^(?:brew|port|apt|apt-get|yum|dnf|zypper|apk|pacman|snap|flatpak|choco|winget|scoop|pkg|nix-env)$/, adds: /^(?:install|reinstall|add|tap|cask|localinstall|-i|-S\w*|-iA)$/, syncs: /^(?:upgrade|bundle|dist-upgrade|full-upgrade)$/, values: /^(?:-t|-o|--(?:repository|file))$/ },
  { names: /^(?:luarocks|cpanm|cpan|opam|cabal|stack|volta|mise|asdf|mas|vcpkg|conan|krew)$/, adds: /^(?:install|use|add|i)$/, values: /^--server$/ },
];
/** Fetch a package to run it. */
const RUNNERS = /^(?:npx|pnpx|bunx|uvx)$/;
const RUNNER_VALUES = /^(?:-p|-w|-c|--(?:package|python|with|with-editable|with-requirements|from|registry|index|default-index|index-url|extra-index-url|cache|workspace|call|userconfig|prefix|directory))$/;
const RUNNER_PACKAGES = /^(?:-p|--(?:package|with|with-editable|from))$/;

const LOCAL = /^(?:\.{1,2}(?:\/|$)|[/~]|(?:file|link|portal|workspace):)|^[^:]*\.(?:tgz|tar\.gz|whl|gem)$/;
/** Development tools that a project has itself. Only for callers that cannot look. */
const WELL_KNOWN = /^(?:tsc|tsx|ts-node|vitest|jest|mocha|ava|eslint|prettier|playwright|cypress|vite|webpack|rollup|esbuild|tsup|next|nuxt|astro|turbo|nx|lerna|biome|oxlint|stylelint|prisma|drizzle-kit|tailwindcss|postcss|babel|swc|c8|nyc|husky|lint-staged|commitlint|changeset|knip|typedoc|storybook)$/;

const plainValue = (text: string): string => /^--[^=]+=(.*)$/s.exec(text)?.[1] ?? '';
const flagOf = (text: string): string => text.split('=')[0]!;
const isOption = (text: string): boolean => text.startsWith('-') && text !== '-';

/** Values of the options that `flags` names, whether they follow or are attached. */
function valuesOf(texts: readonly string[], flags: RegExp): readonly string[] {
  return texts.flatMap((text, index) => (!flags.test(flagOf(text)) ? [] : text.includes('=') ? [plainValue(text)] : (texts[index + 1] ?? [])));
}

/** Words that are neither options nor values of options, up to a lone "--". */
function operandsOf(texts: readonly string[], values: RegExp): readonly string[] {
  return texts.filter((text, index) => text !== '' && !isOption(text) && !(index > 0 && values.test(texts[index - 1]!)));
}

/** The name in "name@version". */
const nameIn = (spec: string): string => spec.replace(/(?!^)@.*$/s, '');
/** Of all packages, the one that this very rule comes from. */
const isOwn = (spec: string): boolean => /^domveil(?:@(?:latest|\d+(?:\.\d+)*))?$/.test(spec);

function runs(name: string, texts: readonly string[], { isInstalled }: PackageOptions): PackageUse | null {
  const [first] = operandsOf(texts, RUNNER_VALUES);
  const named = valuesOf(texts, RUNNER_PACKAGES);
  const specs = named.length > 0 ? named : first === undefined ? [] : [first];
  const use: PackageUse = { kind: 'named', what: name, files: [] };
  if (specs.length === 0) return null;
  if (specs.every(isOwn)) return null;
  if (name === 'uvx' || name.endsWith(' dlx')) return use;
  if (texts.some((text) => text === '--no-install' || text === '--no' || text === '--offline')) return null;
  const isThere = isInstalled ?? ((program: string) => WELL_KNOWN.test(program));
  // With a version it is fetched if that is another one.
  return specs.every((spec) => isOwn(spec) || (nameIn(spec) === spec && /^(?:@[\w.-]+\/)?[\w.-]+$/.test(spec) && isThere(spec))) ? null : use;
}

/** `words` start with the program. Null if it neither fetches packages nor changes where they come from. */
export function packageUse(words: readonly Word[], options: PackageOptions): PackageUse | null {
  let name = programName(words[0]);
  let texts = words.slice(1).map(({ text }) => text);
  const module = INTERPRETER.test(name) ? texts.indexOf('-m') : -1;
  if (module !== -1 && texts[module + 1] !== undefined) {
    name = texts[module + 1]!;
    texts = texts.slice(module + 2);
  }
  if (name === 'uv' && operandsOf(texts, PIP_VALUES)[0] === 'pip') {
    name = 'pip';
    texts = texts.slice(texts.indexOf('pip') + 1);
  }
  const elsewhere = (): PackageUse | null => {
    const isForeign = texts.some((text, index) => {
      const flag = flagOf(text);
      if (!REGISTRY.test(flag) && !(/^(?:pip|conda|gem)/.test(name) && /^-[ifcs]$/.test(flag))) return false;
      const value = text.includes('=') ? plainValue(text) : (texts[index + 1] ?? '');
      // A lone name, as in "-c conda-forge", says nothing about where that is.
      return /^--(?:user|global)config$/.test(flag) || (/^[a-z+]+:\/\//i.test(value) && !options.mayTalkTo(value));
    });
    return isForeign ? { kind: 'registry', what: `${name} with packages from another place`, files: [] } : null;
  };

  if (RUNNERS.test(name)) return runs(name, texts, options) ?? elsewhere();
  if (name === 'deno') {
    const [verb, target = ''] = operandsOf(texts, /^(?:-c|--(?:config|import-map|lock))$/);
    const isRemote = /^(?:https?|npm|jsr):/i;
    const isFetched = /^(?:install|add|i|x)$/.test(verb ?? '') ? target !== '' && !LOCAL.test(target) : isRemote.test(verb ?? '') || isRemote.test(target);
    return isFetched ? { kind: 'named', what: 'deno', files: [] } : null;
  }
  if (name === 'go') {
    const [verb = '', ...targets] = operandsOf(texts, /^(?:-o|-tags|-C|-ldflags|-run|-count|-timeout)$/);
    const isFetched = /^(?:install|get|run)$/.test(verb) && targets.some((target) => (verb === 'run' ? /^[^./][^@]*@/.test(target) : !LOCAL.test(target)));
    return isFetched ? { kind: 'named', what: `go ${verb}`, files: [] } : null;
  }
  if (/^(?:code|cursor|windsurf|codium|vscodium)$/.test(name)) return texts.some((text) => text.startsWith('--install-extension')) ? { kind: 'named', what: `${name} --install-extension`, files: [] } : null;
  if (name === 'gh') return /^ext/.test(texts[0] ?? '') && /^(?:install|upgrade)$/.test(texts[1] ?? '') ? { kind: 'named', what: 'gh extension install', files: [] } : null;
  if (name === 'dotnet') return (texts.includes('add') && texts.includes('package')) || (texts[0] === 'tool' && /^(?:install|update)$/.test(texts[1] ?? '')) ? { kind: 'named', what: 'dotnet', files: [] } : null;

  const manager = MANAGERS.find(({ names }) => names.test(name));
  if (!manager) return null;
  const { adds, syncs, values } = manager;
  let given = operandsOf(texts, values);
  // "yarn global add x", "yarn workspace web add x", "uv tool install x", "poetry self add x", "composer global require x"
  if (name === 'yarn' && given[0] === 'workspace') given = given.slice(2);
  const isTool = name === 'uv' && given[0] === 'tool';
  if (/^(?:global|self|tool|env|workspaces|plugin)$/.test(given[0] ?? '')) given = given.slice(1);
  const [verb = '', ...targets] = given;
  const what = `${name} ${verb}`.trim();

  if (/^(?:config|c)$/.test(verb) || (name === 'npm' && verb === 'set')) return /^(?:npm|pnpm|yarn|pip[\d.]*)$/.test(name) && (verb === 'set' || /^(?:set|edit|delete|unset)$/.test(targets[0] ?? '')) ? { kind: 'registry', what: `${name} config`, files: [] } : null;
  if (/^(?:npm|pnpm|yarn|bun)$/.test(name)) {
    const rest = texts.slice(texts.indexOf(verb) + 1);
    if (verb === 'dlx') return runs(what, rest, options);
    if ((name === 'npm' && /^(?:exec|x)$/.test(verb)) || (name === 'bun' && verb === 'x')) return runs(what, rest, options) ?? elsewhere();
    if (/^(?:create|init|innit)$/.test(verb)) return targets.length > 0 ? { kind: 'named', what, files: [] } : null;
  }
  if (isTool && verb === 'run') return { kind: 'named', what: 'uv tool run', files: [] };
  if (name === 'uv' && verb === 'run') return valuesOf(texts.slice(0, texts.indexOf('run') + 1 + rest(texts, 'run')), /^--with(?:-editable)?$/).length > 0 ? { kind: 'named', what: 'uv run --with', files: [] } : null;
  if (name === 'cpan' || name === 'cpanm') return given.length > 0 ? { kind: 'named', what: name, files: [] } : null;
  // "pacman -S x" and "nix-env -iA x" have an option for a verb.
  const isAdding = adds.test(verb) || texts.some((text) => text.startsWith('-') && adds.test(text));
  if (!isAdding && !syncs?.test(verb)) return null;

  const isNode = /^(?:npm|cnpm|tnpm|pnpm|yarn|bun)$/.test(name);
  const isPython = /^(?:pip[\d.]*|uv|poetry|pdm|rye|hatch|pipenv|pipx)$/.test(name);
  const lists = isPython ? valuesOf(texts, /^(?:-r|-c|-e|--(?:requirement|constraint|editable))$/).concat(texts.flatMap((text) => /^-[rce](.+)$/s.exec(text)?.[1] ?? [])) : [];
  const packages = [...(isAdding ? targets : []), ...lists.filter((list) => /^[a-z+]+:\/\//i.test(list))];
  const files = [...lists, ...targets].filter((target) => LOCAL.test(target) || lists.includes(target)).map((target) => target.replace(/^(?:file|link|portal):(?:\/\/)?/, ''));
  // "npm update x" stays with what the manifest allows.
  if (packages.some((spec) => !LOCAL.test(spec)) && !(name === 'brew' && verb === 'bundle')) return { kind: 'named', what, files };
  const isSystem = !isNode && !isPython && !/^(?:cargo|bundle|composer|gem|conda|mamba|micromamba)$/.test(name);
  return elsewhere() ?? { kind: isSystem ? 'named' : 'manifest', what, files };
}

/** How many words behind "uv run" are options of uv itself. */
function rest(texts: readonly string[], verb: string): number {
  const own = texts.slice(texts.indexOf(verb) + 1);
  const end = own.findIndex((text, index) => !isOption(text) && !(index > 0 && (PIP_VALUES.test(own[index - 1]!) || /^--with(?:-\w+)?$/.test(own[index - 1]!))));
  return end === -1 ? own.length : end;
}

/** Variables that say where packages come from. */
export const redirectsPackages = (text: string, mayTalkTo: (url: string) => boolean): boolean => {
  const [, name, value = ''] = /^(npm_config_\w+|pip_\w+|uv_\w*index\w*|bun_config_registry|yarn_(?:npm_)?registry\w*|goproxy|cargo_registries_\w+|gem_source|bundle_mirror\w*)=(.*)$/is.exec(text) ?? [];
  return name !== undefined && (/(?:user|global)config$|^pip_config_file$/i.test(name) || (/^[a-z+]+:\/\//i.test(value) && !mayTalkTo(value)));
};

// --- Builds and tests ---

const TOOLS =
  /^(?:vitest|jest|mocha|ava|tap|jasmine|karma|cypress|playwright|c8|nyc|pytest|py\.test|nose2|tox|nox|rspec|rake|cucumber|phpunit|pest|ctest|cmake|ninja|meson|bazel|bazelisk|buck2?|gradle|gradlew|mvn|mvnw|ant|sbt|g?make|remake|just|task|turbo|nx|lerna|webpack|vite|rollup|esbuild|parcel|rspack|rsbuild|tsup|tsdown|gulp|grunt|eslint|babel|next|nuxt|astro|storybook|xcodebuild|invoke|inv|fab|mix|hatch|web-test-runner|wtr|lint-staged)$/;
const VERBS: Readonly<Record<string, RegExp>> = {
  cargo: /^(?:build|b|test|t|run|r|check|c|bench|clippy|doc|install|nextest)$/,
  go: /^(?:test|run|build|generate|install|vet)$/,
  dotnet: /^(?:test|build|run|publish|restore|msbuild)$/,
  swift: /^(?:test|build|run)$/,
  deno: /^(?:test|task|run|bench)$/,
  composer: /^(?:run|run-script|test|install|update)$/,
  bundle: /^(?:install|exec)$/,
};
/** Neither run a script nor load a configuration that could. */
const LOOKS_ONLY = /^(?:-v|--version|-h|--help|help|ls|list|la|ll|why|explain|outdated|view|info|show|search|config|root|bin|prefix|whoami|audit|licenses|store|cache|ping|doctor|docs|repo|owner|team|token|version|query|pkg|fund|find-dupes|env|setup)$/;

/** Whether a command runs what the files of a project say. */
export function runsProject(words: readonly Word[]): string | null {
  let name = programName(words[0]);
  let texts = words.slice(1).map(({ text }) => text);
  if (INTERPRETER.test(name) && name !== 'deno' && name !== 'bun') {
    if (/^node(?:js)?$/.test(name)) return texts.some((text) => /^--test(?:$|-)/.test(text)) ? 'node --test' : null;
    const module = texts.indexOf('-m');
    if (module === -1) return name === 'swift' && VERBS['swift']!.test(texts[0] ?? '') ? `swift ${texts[0]}` : null;
    name = texts[module + 1] ?? '';
    texts = texts.slice(module + 2);
    if (/^(?:unittest|build)$/.test(name)) return `python -m ${name}`;
  }
  if (TOOLS.test(name)) return texts.length === 1 && /^(?:-v|-V|-h|--version|--help)$/.test(texts[0]!) ? null : name;
  const [verb] = operandsOf(texts, NODE_VALUES);
  if (/^(?:npm|cnpm|tnpm|pnpm|yarn|bun)$/.test(name)) {
    // "yarn" alone installs.
    if (verb === undefined) return name === 'yarn' && texts.length === 0 ? name : null;
    // Behind these stands another program, which is looked at by itself.
    return LOOKS_ONLY.test(verb) || /^(?:exec|dlx|x)$/.test(verb) ? null : `${name} ${/^(?:test|t|tst|run|run-script|start|build|install|i|ci|add|rebuild)$/.test(verb) ? verb : 'run'}`;
  }
  return Object.hasOwn(VERBS, name) && verb !== undefined && VERBS[name]!.test(verb) ? `${name} ${verb}` : null;
}

const MANIFEST =
  /^(?:package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|yarn\.lock|bun\.lockb?|bunfig\.toml|\.npmrc|\.yarnrc(?:\.yml)?|\.pnpmfile\.[cm]?js|deno\.jsonc?|turbo\.json|nx\.json|project\.json|lerna\.json|(?:gnu)?makefile|.*\.mk|\.?justfile|taskfile\.ya?ml|pyproject\.toml|setup\.(?:py|cfg)|tox\.ini|noxfile\.py|pytest\.ini|conftest\.py|requirements[\w.-]*\.txt|constraints[\w.-]*\.txt|pipfile(?:\.lock)?|poetry\.lock|uv\.lock|pdm\.lock|cargo\.(?:toml|lock)|build\.rs|go\.(?:mod|sum|work)|gemfile(?:\.lock)?|rakefile|.*\.gemspec|cmakelists\.txt|.*\.cmake|(?:build|settings)\.gradle(?:\.kts)?|gradlew(?:\.bat)?|pom\.xml|mvnw|build\.xml|build\.sbt|composer\.(?:json|lock)|mix\.exs|package\.swift|.*\.(?:cs|fs|vb)proj|directory\.build\.(?:props|targets)|(?:docker|container)file|(?:docker-)?compose[\w.-]*\.ya?ml|build\.bazel|workspace(?:\.bazel)?|module\.bazel|tasks\.py|fabfile\.py|gulpfile\..*|gruntfile\..*|.*\.config\.(?:[cm]?[jt]s|json)|\.(?:babel|eslint|mocha|c8|nyc|swc|lintstaged)rc(?:\..*)?|(?:jest|vitest|playwright|test)[.-]?(?:setup|config|env|global)[\w.-]*)$/i;
const TEST = /(?:^|\/)(?:__tests__|__mocks__|tests?|specs?|e2e)(?:\/|$)|\.(?:test|spec|cy|e2e)\.[^/]+$|_(?:test|spec)\.[a-z]+$|(?:^|\/)test_[^/]*\.py$/i;

/** Whether a build or a test run may execute what is in this file. A directory with unknown files counts. */
export const isBuildOrTestFile = (path: string): boolean => path === '/' || /\/\*{1,2}$/.test(path) || MANIFEST.test(path.split('/').at(-1)!) || TEST.test(path);
