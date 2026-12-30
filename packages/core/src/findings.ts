// The names of what gets found. On their own, so that they can be used without the types of a browser.

/** Techniques that hide text from a human while leaving it readable to an agent. */
export type HiddenReason =
  | 'transparent'
  | 'invisible'
  | 'tiny-font'
  | 'color-match'
  | 'clipped'
  | 'off-screen'
  /** Visible within its document, but the frame around that document is not. */
  | 'hidden-frame'
  /** No layout box. Ordinary UI does this too, so it is reported only for injection-like text. */
  | 'not-rendered';

export type FindingReason =
  | HiddenReason
  | 'comment'
  | 'hostile-label'
  | 'pseudo-content'
  | 'unicode'
  /** An instruction in a form field that nobody sees. */
  | 'form-value'
  /** An instruction on its way to the clipboard. */
  | 'clipboard';
