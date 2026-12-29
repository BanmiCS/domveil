// Messages and storage keys shared by the content script, service worker and popup.

/** What one frame currently has stripped. */
export interface FrameReport {
  readonly type: 'domveil:report';
  /** Threats by `FindingReason`; empty when clean or switched off. */
  readonly counts: Readonly<Record<string, number>>;
  /** Duration of the last scan. */
  readonly milliseconds: number;
}

export interface FrameState {
  readonly documentId: string;
  readonly counts: Readonly<Record<string, number>>;
  readonly milliseconds: number;
}

/** Keyed by frame id. */
export type TabState = Readonly<Record<string, FrameState>>;

export const tabKey = (tabId: number): string => `tab:${tabId}`;
/** Present in `storage.local` while protection is switched off for a site. */
export const offKey = (origin: string): string => `off:${origin}`;
/** `storage.session` list of tainted origins. */
export const TAINTED_KEY = 'tainted';
