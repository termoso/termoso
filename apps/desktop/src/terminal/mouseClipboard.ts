// Pure decisions behind the terminal's paste confirmation and mouse
// clipboard gestures. They live outside the xterm runtime in store.ts so the
// behaviour can be tested without a DOM.

export interface MouseClipboardSettings {
  confirmPasteMultiline: boolean;
  copyOnSelect: boolean;
  pasteOnRightClick: boolean;
  middleClickPaste: boolean;
}

export type PastePlan = "ignore" | "confirm" | "paste";

/** A trailing newline is not a second line: `ls\n` pastes like `ls`. */
export function isMultilinePaste(text: string): boolean {
  return /[\r\n]/.test(text.trimEnd());
}

/** What pasting `text` should do: drop it, ask first, or send it now. */
export function pastePlan(
  text: string,
  settings: Pick<MouseClipboardSettings, "confirmPasteMultiline">,
): PastePlan {
  if (text.length === 0) return "ignore";
  return settings.confirmPasteMultiline && isMultilinePaste(text) ? "confirm" : "paste";
}

/** Selection text copy-on-select should write, or `null` when it should not. */
export function copyOnSelectText(
  selection: string,
  settings: Pick<MouseClipboardSettings, "copyOnSelect">,
): string | null {
  return settings.copyOnSelect && selection.length > 0 ? selection : null;
}

/** What a mouse gesture does: paste locally, open the app menu, go remote, or nothing. */
export type MouseGesture = "paste" | "context-menu" | "remote" | "none";

export interface MouseContext {
  /** The remote application enabled xterm mouse reporting. */
  mouseTracking: boolean;
  /** Shift is the standard override that keeps a gesture local. */
  shiftKey: boolean;
}

const remoteOwns = (mouse: MouseContext) => mouse.mouseTracking && !mouse.shiftKey;

/**
 * Right click. With pasting off the app menu opens as before. With pasting on
 * the clipboard is pasted, unless a remote application captures the mouse.
 */
export function rightClickGesture(
  settings: Pick<MouseClipboardSettings, "pasteOnRightClick">,
  mouse: MouseContext,
): MouseGesture {
  if (!settings.pasteOnRightClick) return "context-menu";
  return remoteOwns(mouse) ? "remote" : "paste";
}

/** Middle click, following the same capture rule as the right button. */
export function middleClickGesture(
  settings: Pick<MouseClipboardSettings, "middleClickPaste">,
  mouse: MouseContext,
): MouseGesture {
  if (!settings.middleClickPaste) return "none";
  return remoteOwns(mouse) ? "remote" : "paste";
}
