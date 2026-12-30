// Reads the arguments of curl and wget by their own rules. Whatever is no option and no value of one is an address to
// them, so an unknown word must not be passed over.
import type { Word } from './shell.js';

interface Client {
  /** Short options that take a value, which may follow directly. */
  readonly short: string;
  readonly long: RegExp;
  /** Send the request somewhere else than the address says, or read options from a file. */
  readonly reroutingShort: string;
  readonly reroutingLong: RegExp;
}

const CLIENTS: Readonly<Record<string, Client>> = {
  curl: {
    short: 'AbcCdDeEFHmoPQrtTuUwXyYz',
    long: /^--(?:cacert|capath|cert|cert-type|ciphers|connect-timeout|continue-at|cookie|cookie-jar|create-file-mode|data|data-ascii|data-binary|data-raw|data-urlencode|dump-header|form|form-string|header|json|keepalive-time|key|key-type|limit-rate|max-filesize|max-redirs|max-time|oauth2-bearer|output|output-dir|range|rate|referer|request|request-target|retry|retry-delay|retry-max-time|speed-limit|speed-time|stderr|time-cond|tls-max|trace|trace-ascii|upload-file|user|user-agent|write-out)$/,
    reroutingShort: 'xK',
    reroutingLong: /^--(?:proxy.*|preproxy|socks.*|config|resolve|connect-to|url-query|doh-url|unix-socket|abstract-unix-socket|variable|expand-.*|dns-servers|haproxy-clientip|netrc.*)$/,
  },
  wget: {
    short: 'aAoODPtTwUQlRB',
    long: /^--(?:accept|append-output|body-data|body-file|ca-certificate|certificate|connect-timeout|cut-dirs|directory-prefix|dns-timeout|domains|header|http-password|http-user|level|limit-rate|load-cookies|max-redirect|method|output-document|output-file|password|post-data|post-file|private-key|quota|read-timeout|referer|reject|save-cookies|secure-protocol|timeout|tries|user|user-agent|wait|waitretry)$/,
    reroutingShort: 'ie',
    reroutingLong: /^--(?:config|execute|input-file|base|use-askpass|proxy.*|rejected-log|warc-.*)$/,
  },
};

/** What the parsers of a program and of this file read alike. Without that, one could be shown an address and visit another. */
const PLAIN_ADDRESS = /^(?:https?:\/\/)?(?:[\w.-]+|\[[\da-f:]+\])(?::\d{1,5})?(?:\/[^\s\\]*|[?#][^\s\\@]*)?$/i;

/** Every address that a request would go to, as a URL. null for another program, or if its arguments leave that open. */
export function addressesOf(name: string, args: readonly Word[]): readonly string[] | null {
  const known = name === 'wget2' ? 'wget' : name;
  const client = Object.hasOwn(CLIENTS, known) ? CLIENTS[known]! : null;
  if (!client) return null;
  const addresses: string[] = [];
  const add = ({ text, dynamic }: Word): boolean => {
    if (dynamic || !PLAIN_ADDRESS.test(text)) return false;
    const url = /^https?:\/\//i.test(text) ? text : `http://${text}`;
    addresses.push(url);
    return URL.canParse(url);
  };

  for (let index = 0; index < args.length; index += 1) {
    const { text, dynamic } = args[index]!;
    if (text.startsWith('--')) {
      const [flag = '', ...rest] = text.split('=');
      if (dynamic || client.reroutingLong.test(flag)) return null;
      if (flag === '--url' && rest.length === 0) {
        index += 1;
        if (!args[index] || !add(args[index]!)) return null;
      } else if (rest.length > 0) {
        // curl knows no "--option=value".
        if (name === 'curl') return null;
      } else if (client.long.test(flag)) index += 1;
    } else if (/^-./.test(text)) {
      // "-nv" and its relatives are one option.
      if (name !== 'curl' && /^-n[a-zA-Z]+$/.test(text)) continue;
      for (let at = 1; at < text.length; at += 1) {
        const letter = text[at]!;
        if (client.reroutingShort.includes(letter)) return null;
        if (!client.short.includes(letter)) continue;
        if (at === text.length - 1) index += 1;
        break;
      }
    } else if (!add(args[index]!)) return null;
  }
  return addresses;
}

/** Variables by which a request takes another way than its address says. */
export const reroutes = ({ text }: Word): boolean => /^(?:(?:all|https?|ftp)_proxy|curl_home|wgetrc|xdg_config_home|home)=/i.test(text);
