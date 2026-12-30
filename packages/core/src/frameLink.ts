// Tells a framed document whether its frame can be seen. It cannot find out by itself: a frame with opacity 0 or
// parked off screen looks perfectly normal from the inside.

const HELLO = 'domveil:frame';
/** After this long, the parent has no domveil that could answer. */
const ANSWER_WAIT_MS = 3000;

/** What the page around a frame makes of it: null if the frame is not rendered, so that only the frame itself can tell. */
export type FrameVerdict = boolean | null;

/**
 * True where the page may not run scripts, as in `<iframe sandbox>`. Such a document runs what is injected into its own
 * world once and never calls it back, so only an isolated world can watch it.
 */
export const isScriptless = (): boolean => window.matchMedia('(scripting: none)').matches;

export interface FrameLink {
  /** True while a human cannot see this document because of the frame around it. */
  hidden(): boolean;
  /** Tells the frame around this document that it was scrubbed with what `hidden` said. */
  confirm(): void;
  /** Reports the state of each child frame below `root` to the frame. */
  inform(root: ParentNode, judge: (frame: Element) => FrameVerdict): void;
  /** Keeps hidden frames that have not confirmed yet away from accessibility tools. Nobody sees a difference. */
  cover(): void;
  uncover(): void;
}

interface Child {
  readonly port: MessagePort;
  told?: FrameVerdict;
  confirmed?: boolean;
}

/**
 * Each document hands its parent one end of a channel before page scripts run, and the parent's own listener takes it
 * off the event before the page sees it. So a hostile parent can neither read the channel nor claim to be visible.
 */
export function linkFrames(onChange: () => void): FrameLink {
  /** Undefined until the parent has answered. */
  let verdict: FrameVerdict | undefined;
  let answer: (() => void) | undefined;
  const children = new WeakMap<object, Child>();
  const pending = new Set<HTMLElement>();
  const covered = new Map<HTMLElement, { readonly value: string; readonly priority: string; readonly hadStyle: boolean }>();

  // Frames of any origin may report, and only about themselves: the answer goes to the window that sent this.
  // nosemgrep: javascript.browser.security.insufficient-postmessage-origin-validation.insufficient-postmessage-origin-validation -- no origin to expect; only a constant is read, and it only affects the frame that sent it
  window.addEventListener(
    'message',
    (event) => {
      const [port] = event.ports;
      if (event.data !== HELLO || !port || !event.source) return;
      event.stopImmediatePropagation();
      const child: Child = { port };
      port.onmessage = ({ data }: MessageEvent<unknown>) => {
        child.confirmed = data === true;
        onChange();
      };
      children.set(event.source, child);
      onChange();
    },
    true,
  );
  if (window.parent !== window) {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = ({ data }: MessageEvent<unknown>) => {
      const before = verdict;
      verdict = typeof data === 'boolean' ? data : null;
      // Only a frame that is or was hidden can be covered, waiting for this.
      if (verdict || before) answer = () => port1.postMessage(verdict === true);
      onChange();
    };
    const started = performance.now();
    const giveUp = (): void => {
      if (verdict !== undefined) return;
      if (performance.now() - started < ANSWER_WAIT_MS) return wait();
      verdict = null;
      onChange();
    };
    // Timers never fire in a scriptless document.
    const wait = (): void => void (isScriptless() ? requestIdleCallback(giveUp, { timeout: ANSWER_WAIT_MS }) : setTimeout(giveUp, ANSWER_WAIT_MS));
    wait();
    // nosemgrep: javascript.browser.security.wildcard-postmessage-configuration.wildcard-postmessage-configuration -- a frame cannot know the origin of its parent; this is a constant, and the port only says whether the frame is hidden
    window.parent.postMessage(HELLO, '*', [port2]);
    // The next document in this frame may take a while to report, and this one does not speak for it.
    window.addEventListener('pagehide', () => port1.postMessage(false));
  }

  return {
    hidden() {
      if (window.parent === window) return false;
      // On a busy machine every frame starts out as 0 by 0, before it is given its real size. That says nothing yet, and
      // the parent covers the frame meanwhile if it is hidden.
      if (window.innerWidth === 0 && window.innerHeight === 0 && verdict !== null) return verdict === true;
      return verdict === true || window.innerWidth <= 1 || window.innerHeight <= 1;
    },
    confirm() {
      // Every frame starts out with an empty document, which is about to be replaced.
      if (location.href === 'about:blank') return;
      answer?.();
      answer = undefined;
    },
    inform(root, judge) {
      for (const frame of root.querySelectorAll<HTMLIFrameElement>('iframe, frame, object')) {
        const child = frame.contentWindow ? children.get(frame.contentWindow) : undefined;
        const verdict = judge(frame);
        if (verdict && !child?.confirmed) pending.add(frame);
        if (!child || verdict === child.told) continue;
        child.told = verdict;
        child.port.postMessage(verdict);
      }
    },
    cover() {
      for (const frame of pending) {
        const { style } = frame;
        covered.set(frame, { value: style.getPropertyValue('visibility'), priority: style.getPropertyPriority('visibility'), hadStyle: frame.hasAttribute('style') });
        style.setProperty('visibility', 'hidden', 'important');
      }
      pending.clear();
    },
    uncover() {
      for (const [frame, { value, priority, hadStyle }] of covered) {
        // Unless the page has decided otherwise in the meantime.
        if (frame.style.getPropertyValue('visibility') !== 'hidden' || frame.style.getPropertyPriority('visibility') !== 'important') continue;
        frame.style.setProperty('visibility', value, priority);
        if (!hadStyle && frame.style.length === 0) frame.removeAttribute('style');
      }
      covered.clear();
    },
  };
}
