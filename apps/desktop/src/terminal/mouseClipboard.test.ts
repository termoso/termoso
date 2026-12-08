import { describe, expect, it } from "vitest";
import {
  copyOnSelectText,
  isMultilinePaste,
  middleClickGesture,
  pastePlan,
  rightClickGesture,
} from "./mouseClipboard";

const local = { mouseTracking: false, shiftKey: false };
const captured = { mouseTracking: true, shiftKey: false };
const capturedShift = { mouseTracking: true, shiftKey: true };

describe("pastePlan", () => {
  it("pastes a single line without asking", () => {
    expect(pastePlan("ls -la", { confirmPasteMultiline: true })).toBe("paste");
    expect(pastePlan("echo 'hola'", { confirmPasteMultiline: true })).toBe("paste");
  });

  it("asks before a multi-line paste when confirmation is on", () => {
    expect(pastePlan("echo one\necho two", { confirmPasteMultiline: true })).toBe("confirm");
    expect(pastePlan("cd /srv\r\nmake", { confirmPasteMultiline: true })).toBe("confirm");
  });

  it("pastes multi-line text directly when confirmation is off", () => {
    expect(pastePlan("echo one\necho two", { confirmPasteMultiline: false })).toBe("paste");
  });

  it("ignores an empty clipboard", () => {
    expect(pastePlan("", { confirmPasteMultiline: true })).toBe("ignore");
    expect(pastePlan("", { confirmPasteMultiline: false })).toBe("ignore");
  });

  it("does not treat a trailing newline as a second line", () => {
    expect(isMultilinePaste("ls\n")).toBe(false);
    expect(isMultilinePaste("ls\r\n")).toBe(false);
    expect(pastePlan("ls\n", { confirmPasteMultiline: true })).toBe("paste");
    expect(isMultilinePaste("ls\ncd /tmp")).toBe(true);
  });

  it("keeps Unicode and special characters intact", () => {
    const text = "printf 'ñandú → 漢字 🚀\\t%d'";
    expect(pastePlan(text, { confirmPasteMultiline: true })).toBe("paste");
    expect(pastePlan(`${text}\nrm -rf /tmp/x`, { confirmPasteMultiline: true })).toBe("confirm");
  });

  it("follows a settings change without rebuilding anything", () => {
    const settings = { confirmPasteMultiline: true };
    expect(pastePlan("a\nb", settings)).toBe("confirm");
    settings.confirmPasteMultiline = false;
    expect(pastePlan("a\nb", settings)).toBe("paste");
  });
});

describe("copyOnSelectText", () => {
  it("returns the selection verbatim when enabled", () => {
    expect(copyOnSelectText("héllo → 世界\n", { copyOnSelect: true })).toBe("héllo → 世界\n");
  });

  it("does nothing when disabled", () => {
    expect(copyOnSelectText("selected", { copyOnSelect: false })).toBeNull();
  });

  it("does nothing for an empty selection", () => {
    expect(copyOnSelectText("", { copyOnSelect: true })).toBeNull();
  });

  it("follows a live toggle", () => {
    const settings = { copyOnSelect: false };
    expect(copyOnSelectText("text", settings)).toBeNull();
    settings.copyOnSelect = true;
    expect(copyOnSelectText("text", settings)).toBe("text");
  });
});

describe("rightClickGesture", () => {
  it("opens the app menu when pasting is off", () => {
    expect(rightClickGesture({ pasteOnRightClick: false }, local)).toBe("context-menu");
  });

  it("pastes when pasting is on", () => {
    expect(rightClickGesture({ pasteOnRightClick: true }, local)).toBe("paste");
  });

  it("leaves the click to a remote application that captures the mouse", () => {
    expect(rightClickGesture({ pasteOnRightClick: true }, captured)).toBe("remote");
  });

  it("still pastes with Shift held over a mouse-capturing application", () => {
    expect(rightClickGesture({ pasteOnRightClick: true }, capturedShift)).toBe("paste");
  });

  it("follows a live toggle", () => {
    const settings = { pasteOnRightClick: false };
    expect(rightClickGesture(settings, local)).toBe("context-menu");
    settings.pasteOnRightClick = true;
    expect(rightClickGesture(settings, local)).toBe("paste");
  });
});

describe("middleClickGesture", () => {
  it("is inert when the preference is off", () => {
    expect(middleClickGesture({ middleClickPaste: false }, local)).toBe("none");
  });

  it("pastes when the preference is on", () => {
    expect(middleClickGesture({ middleClickPaste: true }, local)).toBe("paste");
  });

  it("leaves the click to a remote application that captures the mouse", () => {
    expect(middleClickGesture({ middleClickPaste: true }, captured)).toBe("remote");
  });

  it("still pastes with Shift held over a mouse-capturing application", () => {
    expect(middleClickGesture({ middleClickPaste: true }, capturedShift)).toBe("paste");
  });

  it("follows a live toggle", () => {
    const settings = { middleClickPaste: false };
    expect(middleClickGesture(settings, local)).toBe("none");
    settings.middleClickPaste = true;
    expect(middleClickGesture(settings, local)).toBe("paste");
  });
});
